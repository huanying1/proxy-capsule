package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const maxClashProfileBytes = 4 << 20
const maxGeodataBytes = 128 << 20

type geodataAsset struct {
	destination string
	sources     []string
}

var geodataAssets = []geodataAsset{
	{"Country.mmdb", []string{"Country.mmdb", "country.mmdb"}},
	{"GeoIP.dat", []string{"GeoIP.dat", "geoip.dat"}},
	{"GeoSite.dat", []string{"GeoSite.dat", "geosite.dat"}},
	{"ASN.mmdb", []string{"ASN.mmdb", "GeoLite2-ASN.mmdb"}},
}

func copyGeodataAsset(source, destination string) bool {
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxGeodataBytes {
		return false
	}
	from, err := os.Open(source)
	if err != nil {
		return false
	}
	defer from.Close()
	to, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return false
	}
	_, writeErr := io.CopyN(to, from, info.Size())
	closeErr := to.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(destination)
		return false
	}
	return true
}

func seedGeodata(destination string, directories []string) {
	for _, asset := range geodataAssets {
		target := filepath.Join(destination, asset.destination)
		found := false
		for _, directory := range directories {
			for _, name := range asset.sources {
				if copyGeodataAsset(filepath.Join(directory, name), target) {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
	}
}

func geodataDirectories(explicit, executable, profile string) ([]string, error) {
	dirs := make([]string, 0)
	if explicit != "" {
		directory, err := filepath.Abs(explicit)
		if err != nil {
			return nil, publicError("geodata_directory_unavailable")
		}
		info, err := os.Stat(directory)
		if err != nil || !info.IsDir() {
			return nil, publicError("geodata_directory_unavailable")
		}
		dirs = append(dirs, directory)
	}
	base := filepath.Dir(executable)
	dirs = append(dirs, filepath.Join(base, "resources"), base, filepath.Dir(profile))
	return append(dirs, mihomoDataDirs()...), nil
}

func isolatedClashProfile(path string, port int) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, publicError("profile_invalid")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxClashProfileBytes+1))
	if err != nil || len(data) > maxClashProfileBytes {
		return nil, publicError("profile_invalid")
	}
	input := make(map[string]any)
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var extra any
	if decoder.Decode(&input) != nil || decoder.Decode(&extra) != io.EOF {
		return nil, publicError("profile_invalid")
	}
	for _, key := range []string{"proxy-providers", "rule-providers"} {
		if value, present := input[key]; present && value != nil {
			entries, ok := value.(map[string]any)
			if !ok || len(entries) > 0 {
				return nil, publicError("profile_unsupported")
			}
		}
	}
	proxies, ok := input["proxies"].([]any)
	if !ok || len(proxies) == 0 {
		return nil, publicError("profile_unsupported")
	}
	output := map[string]any{
		"mixed-port":          port,
		"allow-lan":           false,
		"bind-address":        "127.0.0.1",
		"external-controller": "",
		"tun":                 map[string]any{"enable": false},
		"profile":             map[string]any{"store-selected": false, "store-fake-ip": false},
		"find-process-mode":   "off",
		"geo-auto-update":     false,
		"log-level":           "silent",
		"mode":                "rule",
	}
	for _, key := range []string{"proxies", "proxy-groups", "rules", "hosts", "mode", "ipv6", "unified-delay", "geodata-mode", "geodata-loader"} {
		if value, present := input[key]; present {
			output[key] = value
		}
	}
	if value, present := input["dns"]; present {
		dns, ok := value.(map[string]any)
		if !ok {
			return nil, publicError("profile_invalid")
		}
		delete(dns, "listen")
		output["dns"] = dns
	}
	result, err := yaml.Marshal(output)
	if err != nil {
		return nil, publicError("profile_invalid")
	}
	return result, nil
}

func locateMihomo(explicit string) (string, error) {
	if explicit != "" {
		path, err := filepath.Abs(explicit)
		if err == nil && regularFile(path) {
			return path, nil
		}
		return "", publicError("mihomo_unavailable")
	}
	binary, _ := os.Executable()
	for _, name := range mihomoNames {
		if binary != "" {
			path := filepath.Join(filepath.Dir(binary), name)
			if regularFile(path) {
				return path, nil
			}
		}
		if path, err := exec.LookPath(name); err == nil {
			if absolute, err := filepath.Abs(path); err == nil {
				return absolute, nil
			}
		}
		for _, dir := range mihomoInstallDirs() {
			path := filepath.Join(dir, name)
			if regularFile(path) {
				return path, nil
			}
		}
	}
	return "", publicError("mihomo_unavailable")
}

func regularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func availablePort() (int, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, publicError("mihomo_start_failed")
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func isolatedEnv() []string {
	clean := make([]string, 0)
	for _, value := range os.Environ() {
		name, _, _ := strings.Cut(value, "=")
		switch strings.ToUpper(name) {
		case "CLASH_HOME_DIR", "SAFE_PATHS", "SKIP_SAFE_PATH_CHECK":
		default:
			clean = append(clean, value)
		}
	}
	return clean
}

func waitForMihomo(ctx context.Context, pid, port int, exited <-chan error) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	timer := time.NewTimer(45 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-exited:
			return publicError("mihomo_exited")
		case <-timer.C:
			return publicError("mihomo_timeout")
		case <-tick.C:
			if ownsLoopbackListener(pid, port) {
				return nil
			}
		}
	}
}

func runClash(ctx context.Context, source, explicit, geodataDirectory string) error {
	if ctx.Err() != nil {
		return nil
	}
	report(event{Event: "status", Status: "preparing", Format: "clash"})
	mihomo, err := locateMihomo(explicit)
	if err != nil {
		return err
	}
	geoDirs, err := geodataDirectories(geodataDirectory, mihomo, source)
	if err != nil {
		return err
	}
	port, err := availablePort()
	if err != nil {
		return err
	}
	config, err := isolatedClashProfile(source, port)
	if err != nil {
		return err
	}
	directory, err := os.MkdirTemp("", "proxy-capsule-clash-")
	if err != nil {
		return publicError("mihomo_start_failed")
	}
	defer os.RemoveAll(directory)
	seedGeodata(directory, geoDirs)
	profile := filepath.Join(directory, "config.yaml")
	if os.WriteFile(profile, config, 0600) != nil {
		return publicError("mihomo_start_failed")
	}
	if ctx.Err() != nil {
		return nil
	}

	report(event{Event: "status", Status: "connecting", Format: "clash"})
	command := exec.CommandContext(ctx, mihomo, "-d", directory, "-f", profile)
	configureChild(command)
	command.Dir = directory
	command.Env = isolatedEnv()
	command.Stdout, command.Stderr = io.Discard, io.Discard
	if err := command.Start(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return publicError("mihomo_start_failed")
	}
	exited := make(chan error, 1)
	go func() {
		exited <- command.Wait()
		close(exited)
	}()
	defer func() {
		_ = command.Process.Kill()
		<-exited
	}()
	if err := waitForMihomo(ctx, command.Process.Pid, port, exited); err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	report(event{Event: "ready", Port: port, ProxyURL: "socks5://" + address, Format: "clash"})
	select {
	case <-ctx.Done():
		return nil
	case <-exited:
		if ctx.Err() != nil {
			return nil
		}
		return publicError("mihomo_exited")
	}
}
