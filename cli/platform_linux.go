package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

var mihomoNames = []string{"mihomo", "verge-mihomo"}

func settingsDir() (string, error) {
	root, err := os.UserConfigDir()
	return filepath.Join(root, "proxy-capsule"), err
}

func mihomoInstallDirs() []string {
	if home, err := os.UserHomeDir(); err == nil {
		return []string{filepath.Join(home, ".local", "bin")}
	}
	return nil
}

func mihomoDataDirs() []string {
	if root, err := os.UserConfigDir(); err == nil {
		return []string{filepath.Join(root, "mihomo"), filepath.Join(root, "clash"),
			filepath.Join(root, "io.github.clash-verge-rev.clash-verge-rev")}
	}
	return nil
}

func openVPNCommand(script, option, profile string) (*exec.Cmd, error) {
	if option == "--profile" && os.Geteuid() != 0 {
		return nil, publicError("openvpn_requires_root")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		return nil, publicError("python_unavailable")
	}
	command := exec.Command(python, script, "--json", option, profile)
	configureChild(command)
	return command, nil
}

func configureChild(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}

func ownsLoopbackListener(pid, port int) bool {
	listeners, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return false
	}
	address := fmt.Sprintf("0100007F:%04X", port)
	for _, line := range strings.Split(string(listeners), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 9 && fields[1] == address && fields[3] == "0A" && hasSocket(pid, fields[9]) {
			return true
		}
	}
	return false
}

func hasSocket(pid int, inode string) bool {
	directory := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	files, err := os.ReadDir(directory)
	if err != nil {
		return false
	}
	socket := "socket:[" + inode + "]"
	for _, file := range files {
		if target, err := os.Readlink(filepath.Join(directory, file.Name())); err == nil && target == socket {
			return true
		}
	}
	return false
}
