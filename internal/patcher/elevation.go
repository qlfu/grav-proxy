package patcher

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const elevatedTrayTaskName = "GravProxyTray"

var (
	modShell32Elev    = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW = modShell32Elev.NewProc("ShellExecuteW")
)

func IsProcessElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func LaunchElevated(exePath string, args ...string) error {
	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	var quoted []string
	for _, a := range args {
		if strings.ContainsAny(a, " \t\"") {
			quoted = append(quoted, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
		} else {
			quoted = append(quoted, a)
		}
	}
	params := strings.Join(quoted, " ")
	var paramsPtr *uint16
	if params != "" {
		paramsPtr, err = windows.UTF16PtrFromString(params)
		if err != nil {
			return err
		}
	}
	dirPtr, _ := windows.UTF16PtrFromString(filepath.Dir(exePath))
	const swHide = 0
	const swNormal = 1
	showCmd := uintptr(swNormal)
	for _, a := range args {
		if strings.EqualFold(a, "--tray") {
			showCmd = uintptr(swHide)
			break
		}
	}
	r, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(filePtr)),
		uintptr(unsafe.Pointer(paramsPtr)),
		uintptr(unsafe.Pointer(dirPtr)),
		showCmd,
	)
	if r <= 32 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return fmt.Errorf("UAC elevation failed (code %d): %w", r, callErr)
		}
		return fmt.Errorf("UAC elevation cancelled or failed (code %d)", r)
	}
	return nil
}

func SetElevatedTrayAutostart(selfExe string) error {
	if !IsProcessElevated() {
		return fmt.Errorf("administrator privileges required for elevated logon task")
	}
	tr := fmt.Sprintf(`"%s" --tray`, selfExe)
	cmd := exec.Command("schtasks.exe", "/Create", "/TN", elevatedTrayTaskName, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F", "/TR", tr)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("schtasks create: %w (%s)", err, msg)
		}
		return fmt.Errorf("schtasks create: %w", err)
	}
	RemoveTrayAutostartRunKeyOnly()
	return nil
}

func RemoveElevatedTrayAutostart() {
	cmd := exec.Command("schtasks.exe", "/Delete", "/TN", elevatedTrayTaskName, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	_ = cmd.Run()
}
