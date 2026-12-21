//go:build windows

package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	shell32DLL          = syscall.NewLazyDLL("shell32.dll")
	procShellExecuteW   = shell32DLL.NewProc("ShellExecuteW")
	errShellExecuteFail = fmt.Errorf("ShellExecuteW 调用失败")
)

// openBrowser 通过 Windows ShellExecuteW 用系统默认浏览器打开网址，
// 不依赖外部命令行工具，也不会弹出额外的控制台窗口。
func openBrowser(url string) error {
	verb, err := syscall.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	file, err := syscall.UTF16PtrFromString(url)
	if err != nil {
		return err
	}
	const swShowNormal = 1
	r, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		0,
		0,
		swShowNormal,
	)
	if r <= 32 {
		return fmt.Errorf("%w (code=%d)", errShellExecuteFail, r)
	}
	return nil
}
