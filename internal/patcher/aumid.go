package patcher

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32DLL                                  = windows.NewLazySystemDLL("shell32.dll")
	procSetCurrentProcessExplicitAppUserModelID = shell32DLL.NewProc("SetCurrentProcessExplicitAppUserModelID")
)

func SetProcessAppUserModelID(appID string) error {
	id := strings.TrimSpace(appID)
	if id == "" {
		return fmt.Errorf("empty AppUserModelID")
	}
	u16, err := windows.UTF16PtrFromString(id)
	if err != nil {
		return err
	}
	hr, _, _ := procSetCurrentProcessExplicitAppUserModelID.Call(uintptr(unsafe.Pointer(u16)))
	if hresultFailed(hr) {
		return fmt.Errorf("SetCurrentProcessExplicitAppUserModelID(0x%08x)", uint32(hr))
	}
	return nil
}

func hresultFailed(hr uintptr) bool {
	return int32(hr) < 0
}
