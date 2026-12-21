//go:build !windows

package main

import (
	"os/exec"
	"runtime"
)

// openBrowser 在非 Windows 平台调用系统自带的打开命令。
func openBrowser(url string) error {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	cmd := exec.Command(name, url)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
