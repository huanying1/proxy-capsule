package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type profile struct {
	Path        string    `json:"path"`
	Name        string    `json:"name"`
	ModifiedUTC time.Time `json:"modifiedUtc"`
	Format      string    `json:"format"`
}

type settings struct {
	ProfileDirectory string `json:"profileDirectory"`
	MihomoPath       string `json:"mihomoPath"`
}

type event struct {
	Event    string `json:"event"`
	Code     string `json:"code,omitempty"`
	Status   string `json:"status,omitempty"`
	Format   string `json:"format,omitempty"`
	Port     int    `json:"port,omitempty"`
	ProxyURL string `json:"proxyUrl,omitempty"`
	Nonce    string `json:"nonce,omitempty"`
}

type publicError string

func (err publicError) Error() string { return string(err) }

const usage = `Proxy Capsule CLI

proxy-capsule profiles [--directory PATH]
proxy-capsule check-profile [--profile PATH] [--directory PATH]
proxy-capsule proxy [--profile PATH] [--directory PATH] [--mihomo EXE] [--geodata-directory PATH]

Profiles are listed newest first. Proxy mode uses the newest profile when
--profile is omitted and reports status as JSON lines. Send stop followed by
a newline or close standard input to end the session.
`

func readSettings() (settings, error) {
	var data settings
	root, err := settingsDir()
	if err != nil {
		return data, publicError("settings_unavailable")
	}
	file, err := os.ReadFile(filepath.Join(root, "settings.json"))
	if errors.Is(err, os.ErrNotExist) {
		return data, nil
	}
	if err != nil || json.Unmarshal(bytes.TrimPrefix(file, []byte{0xef, 0xbb, 0xbf}), &data) != nil {
		return data, publicError("settings_unavailable")
	}
	return data, nil
}

func profileFormat(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ovpn":
		return "openvpn"
	case ".yml", ".yaml":
		return "clash"
	default:
		return ""
	}
}

func listProfiles(directory string) ([]profile, error) {
	items := make([]profile, 0)
	absolute, err := filepath.Abs(directory)
	if err != nil || directory == "" {
		return nil, publicError("profile_directory_unavailable")
	}
	entries, err := os.ReadDir(absolute)
	if errors.Is(err, os.ErrNotExist) {
		return items, nil
	}
	if err != nil {
		return nil, publicError("profile_directory_unavailable")
	}
	for _, entry := range entries {
		format := profileFormat(entry.Name())
		if format == "" || entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		items = append(items, profile{filepath.Join(absolute, entry.Name()), entry.Name(), info.ModTime().UTC(), format})
	}
	sort.Slice(items, func(i, j int) bool {
		left, right := items[i], items[j]
		if !left.ModifiedUTC.Equal(right.ModifiedUTC) {
			return left.ModifiedUTC.After(right.ModifiedUTC)
		}
		if left.Format != right.Format {
			return left.Format == "clash"
		}
		return left.Name < right.Name
	})
	return items, nil
}

func chooseProfile(path, directory string) (profile, error) {
	if path == "" {
		items, err := listProfiles(directory)
		if err != nil {
			return profile{}, err
		}
		if len(items) == 0 {
			return profile{}, publicError("profile_not_found")
		}
		return items[0], nil
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return profile{}, publicError("profile_invalid")
	}
	info, err := os.Stat(absolute)
	if err != nil || !info.Mode().IsRegular() || profileFormat(absolute) == "" {
		return profile{}, publicError("profile_invalid")
	}
	return profile{absolute, info.Name(), info.ModTime().UTC(), profileFormat(absolute)}, nil
}

func report(value any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
}

func watchInput(input io.Reader, stop context.CancelFunc) {
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) == "stop" {
			break
		}
	}
	stop()
}

func sidecarPath() (string, error) {
	binary, err := os.Executable()
	if err != nil {
		return "", publicError("openvpn_helper_unavailable")
	}
	path := filepath.Join(filepath.Dir(binary), "vpn_proxy.py")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", publicError("openvpn_helper_unavailable")
	}
	return path, nil
}

func runOpenVPN(ctx context.Context, item profile, check bool) error {
	path, err := sidecarPath()
	if err != nil {
		return err
	}
	option := "--profile"
	if check {
		option = "--check-profile"
	}
	command, err := openVPNCommand(path, option, item.Path)
	if err != nil {
		return err
	}
	command.Stderr = io.Discard
	stdout, err := command.StdoutPipe()
	if err != nil {
		return publicError("openvpn_start_failed")
	}
	var input io.WriteCloser
	if !check {
		input, err = command.StdinPipe()
		if err != nil {
			return publicError("openvpn_start_failed")
		}
		defer input.Close()
	}
	if err := command.Start(); err != nil {
		return publicError("openvpn_start_failed")
	}
	done := make(chan struct{})
	defer close(done)
	if input != nil {
		go stopOpenVPN(ctx, command, input, done)
	}
	scanner := bufio.NewScanner(stdout)
	var reported publicError
	stopped := false
	for scanner.Scan() {
		var entry event
		if json.Unmarshal(scanner.Bytes(), &entry) != nil {
			continue
		}
		entry.Format = "openvpn"
		switch entry.Event {
		case "status", "ready", "profile-valid":
			report(entry)
		case "error":
			reported = publicError(entry.Code)
		case "stopped":
			stopped = true
		}
	}
	waitErr := command.Wait()
	if ctx.Err() != nil || stopped {
		return nil
	}
	if reported != "" {
		return reported
	}
	if waitErr != nil || scanner.Err() != nil {
		return publicError("openvpn_failed")
	}
	return nil
}

func stopOpenVPN(ctx context.Context, command *exec.Cmd, input io.WriteCloser, done <-chan struct{}) {
	select {
	case <-done:
		return
	case <-ctx.Done():
	}
	_, _ = io.WriteString(input, "stop\n")
	_ = input.Close()
	timer := time.NewTimer(12 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		_ = command.Process.Kill()
	}
}

func defaultDirectory() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "Downloads")
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		_, _ = io.WriteString(os.Stdout, usage)
		return nil
	}
	action := args[0]
	switch action {
	case "profiles", "check-profile", "proxy":
	default:
		return publicError("invalid_command")
	}
	options := flag.NewFlagSet(action, flag.ContinueOnError)
	options.SetOutput(io.Discard)
	directory := options.String("directory", "", "")
	path := options.String("profile", "", "")
	mihomo := options.String("mihomo", "", "")
	geodata := options.String("geodata-directory", "", "")
	if err := options.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		_, _ = io.WriteString(os.Stdout, usage)
		return nil
	} else if err != nil || options.NArg() != 0 {
		return publicError("invalid_arguments")
	}
	if (*directory == "" && *path == "") || (action == "proxy" && *mihomo == "") {
		saved, err := readSettings()
		if err != nil {
			return err
		}
		if *directory == "" {
			*directory = saved.ProfileDirectory
		}
		if *mihomo == "" {
			*mihomo = saved.MihomoPath
		}
	}
	if *directory == "" {
		*directory = defaultDirectory()
	}
	if action == "profiles" {
		if *path != "" || *mihomo != "" || *geodata != "" {
			return publicError("invalid_arguments")
		}
		items, err := listProfiles(*directory)
		if err == nil {
			report(items)
		}
		return err
	}
	item, err := chooseProfile(*path, *directory)
	if err != nil {
		return err
	}
	if action == "check-profile" {
		if item.Format == "openvpn" {
			return runOpenVPN(ctx, item, true)
		}
		if _, err := isolatedClashProfile(item.Path, 1); err != nil {
			return err
		}
		report(event{Event: "profile-valid", Format: item.Format})
		return nil
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go watchInput(os.Stdin, stop)
	if item.Format == "clash" {
		err = runClash(ctx, item.Path, *mihomo, *geodata)
	} else {
		err = runOpenVPN(ctx, item, false)
	}
	if err == nil {
		report(event{Event: "stopped", Format: item.Format})
	}
	return err
}

func main() {
	ctx, release := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:])
	release()
	if err != nil {
		var code publicError
		if !errors.As(err, &code) {
			code = "startup"
		}
		report(event{Event: "error", Code: string(code)})
		os.Exit(1)
	}
}
