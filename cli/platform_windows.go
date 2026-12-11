package main

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var mihomoNames = []string{"mihomo.exe", "verge-mihomo.exe"}

func settingsDir() (string, error) {
	root := os.Getenv("LOCALAPPDATA")
	if root == "" {
		config, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		root = config
	}
	current := filepath.Join(root, "ProxyCapsule")
	if info, err := os.Stat(current); err == nil && info.IsDir() {
		return current, nil
	}
	legacy := filepath.Join(root, "CompanyVpnBrowser")
	if info, err := os.Stat(legacy); err == nil && info.IsDir() {
		return legacy, nil
	}
	return current, nil
}

func mihomoInstallDirs() []string {
	var dirs []string
	for _, key := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
		root := os.Getenv(key)
		if root == "" {
			continue
		}
		if key == "LOCALAPPDATA" {
			root = filepath.Join(root, "Programs")
		}
		dirs = append(dirs, filepath.Join(root, "Clash Verge"), filepath.Join(root, "Mihomo"))
	}
	return dirs
}

func mihomoDataDirs() []string {
	var dirs []string
	for _, key := range []string{"APPDATA", "LOCALAPPDATA"} {
		root := os.Getenv(key)
		if root != "" {
			dirs = append(dirs, filepath.Join(root, "io.github.clash-verge-rev.clash-verge-rev"), filepath.Join(root, "mihomo"))
		}
	}
	return dirs
}

func wslPath(path string) (string, error) {
	if len(path) < 3 || path[1] != ':' || (path[2] != '\\' && path[2] != '/') {
		return "", publicError("unsupported_path")
	}
	drive := strings.ToLower(path[:1])
	if drive[0] < 'a' || drive[0] > 'z' {
		return "", publicError("unsupported_path")
	}
	return "/mnt/" + drive + "/" + strings.ReplaceAll(path[3:], "\\", "/"), nil
}

func openVPNCommand(script, option, profile string) (*exec.Cmd, error) {
	scriptPath, err := wslPath(script)
	if err != nil {
		return nil, err
	}
	profilePath, err := wslPath(profile)
	if err != nil {
		return nil, err
	}
	wsl := filepath.Join(os.Getenv("SystemRoot"), "System32", "wsl.exe")
	if !regularFile(wsl) {
		return nil, publicError("wsl_unavailable")
	}
	command := exec.Command(wsl, "-d", "Ubuntu", "-u", "root", "--exec", "/usr/bin/python3",
		scriptPath, "--json", option, profilePath)
	command.Env = append(os.Environ(), "WSL_UTF8=1")
	configureChild(command)
	return command, nil
}

func configureChild(command *exec.Cmd) {
	const createNoWindow = 0x08000000
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

var getTCPListeners = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

func ownsLoopbackListener(pid, port int) bool {
	const (
		ipv4             = 2
		ownerPIDListener = 3
		bufferTooSmall   = 122
		listening        = 2
		entrySize        = 24
	)
	var size uint32
	var table []byte
	for attempt := 0; attempt < 3; attempt++ {
		var buffer uintptr
		if len(table) > 0 {
			buffer = uintptr(unsafe.Pointer(&table[0]))
		}
		result, _, _ := getTCPListeners.Call(buffer, uintptr(unsafe.Pointer(&size)), 0, ipv4, ownerPIDListener, 0)
		if result == bufferTooSmall && size >= 4 && size <= 8<<20 {
			table = make([]byte, size)
			continue
		}
		if result != 0 || len(table) < 4 {
			return false
		}
		count := min(int(binary.LittleEndian.Uint32(table[:4])), (len(table)-4)/entrySize)
		for index := 0; index < count; index++ {
			entry := table[4+index*entrySize : 4+(index+1)*entrySize]
			if binary.LittleEndian.Uint32(entry[:4]) == listening &&
				entry[4] == 127 && entry[5] == 0 && entry[6] == 0 && entry[7] == 1 &&
				int(binary.BigEndian.Uint16(entry[8:10])) == port &&
				int(binary.LittleEndian.Uint32(entry[20:24])) == pid {
				return true
			}
		}
		return false
	}
	return false
}
