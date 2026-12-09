package patcher

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/go-ole/go-ole"
	"golang.org/x/sys/windows"
)

const (
	elevatedTrayTaskName    = "GravProxyTray"
	trustedInstallerSIDText = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	fileDeleteChild         = 0x00000040
	adminWriteCheckMask     = windows.GENERIC_ALL |
		windows.GENERIC_WRITE |
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.DELETE |
		windows.FILE_WRITE_DATA |
		windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_EA |
		fileDeleteChild |
		windows.FILE_WRITE_ATTRIBUTES
	volumeRootAdminWriteCheckMask = windows.GENERIC_ALL |
		windows.GENERIC_WRITE |
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.DELETE |
		windows.FILE_WRITE_DATA |
		fileDeleteChild
	maxElevatedBinaryBytes = 256 << 20
	wtsCurrentSession      = ^uint32(0)
	wtsUserNameInfoClass   = 5
	wtsDomainNameInfoClass = 7
	swHide                 = 0
	swNormal               = 1
	seeMaskNoCloseProcess  = 0x00000040
	seeMaskNoAsync         = 0x00000100
	seeMaskFlagNoUI        = 0x00000400
)

var (
	ErrUACCancelled = errors.New("UAC elevation cancelled by user")

	modShell32Elev                  = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW               = modShell32Elev.NewProc("ShellExecuteW")
	procShellExecuteExW             = modShell32Elev.NewProc("ShellExecuteExW")
	modKernel32Elev                 = windows.NewLazySystemDLL("kernel32.dll")
	procMultiByteToWideChar         = modKernel32Elev.NewProc("MultiByteToWideChar")
	modAdvapi32Elev                 = windows.NewLazySystemDLL("advapi32.dll")
	procCreateProcessWithTokenW     = modAdvapi32Elev.NewProc("CreateProcessWithTokenW")
	modUserenvElev                  = windows.NewLazySystemDLL("userenv.dll")
	procCreateEnvironmentBlock      = modUserenvElev.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock     = modUserenvElev.NewProc("DestroyEnvironmentBlock")
	modWtsapi32Elev                 = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformationW = modWtsapi32Elev.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory               = modWtsapi32Elev.NewProc("WTSFreeMemory")
	procGetShellWindow              = user32DLL.NewProc("GetShellWindow")

	startProcessDeElevatedFn = startProcessDeElevatedImpl
)

func IsProcessElevated() bool {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	// Pass Token(0) so CheckTokenMembership duplicates the process primary token into an impersonation token.
	member, err := windows.Token(0).IsMember(adminSID)
	return err == nil && member
}

func ElevatedInstallDir() string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || strings.TrimSpace(base) == "" {
		base = strings.TrimSpace(os.Getenv("ProgramFiles"))
	}
	if base == "" {
		return ""
	}
	return filepath.Join(filepath.Clean(base), "GravProxy")
}

func ElevatedBinaryPath() string {
	dir := ElevatedInstallDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "GravProxy.exe")
}

func isPathInsideDir(path, dir string) bool {
	p := filepath.Clean(strings.TrimSpace(path))
	d := filepath.Clean(strings.TrimSpace(dir))
	if p == "" || p == "." || d == "" || d == "." {
		return false
	}
	if strings.EqualFold(p, d) {
		return true
	}
	if !strings.HasSuffix(d, string(filepath.Separator)) {
		d += string(filepath.Separator)
	}
	return len(p) > len(d) && strings.EqualFold(p[:len(d)], d)
}

func CheckUpdateElevation(curExe string, elevated bool) error {
	return checkUpdateElevationWith(curExe, elevated, ElevatedInstallDir(), ElevatedBinaryPath(), func(p string) bool {
		_, err := os.Lstat(p)
		return err == nil
	})
}

func checkUpdateElevationWith(curExe string, elevated bool, elevDir, elevBin string, fileExists func(string) bool) error {
	if elevated {
		return nil
	}
	if elevDir != "" && isPathInsideDir(curExe, elevDir) {
		return fmt.Errorf("GravProxy установлен в защищённый каталог Program Files — для обновления нажмите «Запустить от администратора»")
	}
	if elevBin != "" && fileExists != nil && fileExists(elevBin) {
		return fmt.Errorf("обнаружена защищённая установка GravProxy в Program Files — для обновления нажмите «Запустить от администратора»")
	}
	return nil
}

func enableCurrentProcessPrivilege(name string) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()

	privName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, privName, &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges: [1]windows.LUIDAndAttributes{
			{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED},
		},
	}
	return windows.AdjustTokenPrivileges(tok, false, &tp, uint32(unsafe.Sizeof(tp)), nil, nil)
}

func StartProcessDeElevated(hideWindow bool, exe string, args ...string) error {
	return startProcessDeElevatedFn(hideWindow, exe, args...)
}

func startProcessDeElevatedImpl(hideWindow bool, exe string, args ...string) error {
	if strings.TrimSpace(exe) == "" {
		return errors.New("empty executable path")
	}
	shellHwnd, _, _ := procGetShellWindow.Call()
	if shellHwnd == 0 {
		return errors.New("shell window not found")
	}
	var shellPID uint32
	_, _, _ = procGetWindowThreadProcessId.Call(shellHwnd, uintptr(unsafe.Pointer(&shellPID)))
	if shellPID == 0 {
		return errors.New("shell process id not found")
	}

	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, shellPID)
	if err != nil {
		hProc, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, shellPID)
		if err != nil {
			return err
		}
	}
	defer windows.CloseHandle(hProc)

	var shellTok windows.Token
	if err := windows.OpenProcessToken(hProc, windows.TOKEN_DUPLICATE, &shellTok); err != nil {
		return err
	}
	defer shellTok.Close()

	const desiredAccess = windows.TOKEN_QUERY |
		windows.TOKEN_ASSIGN_PRIMARY |
		windows.TOKEN_DUPLICATE |
		windows.TOKEN_ADJUST_DEFAULT |
		windows.TOKEN_ADJUST_SESSIONID
	var primaryTok windows.Token
	if err := windows.DuplicateTokenEx(shellTok, desiredAccess, nil, windows.SecurityImpersonation, windows.TokenPrimary, &primaryTok); err != nil {
		return err
	}
	defer primaryTok.Close()

	_ = enableCurrentProcessPrivilege("SeImpersonatePrivilege")

	resolvedExe := exe
	if !filepath.IsAbs(resolvedExe) {
		if lp, lpErr := exec.LookPath(resolvedExe); lpErr == nil {
			resolvedExe = lp
		}
	}
	argv := make([]string, 0, 1+len(args))
	argv = append(argv, resolvedExe)
	argv = append(argv, args...)
	cmdLineBuf, err := windows.UTF16FromString(windows.ComposeCommandLine(argv))
	if err != nil {
		return err
	}
	var appNamePtr *uint16
	var workDirPtr *uint16
	if filepath.IsAbs(resolvedExe) {
		appNamePtr, err = windows.UTF16PtrFromString(resolvedExe)
		if err != nil {
			return err
		}
		if dir := filepath.Dir(resolvedExe); dir != "" && dir != "." {
			workDirPtr, _ = windows.UTF16PtrFromString(dir)
		}
	}

	var envBlock uintptr
	var creationFlags uint32
	if hideWindow {
		creationFlags |= windows.CREATE_NO_WINDOW
	}
	if r, _, _ := procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(primaryTok), 0); r != 0 && envBlock != 0 {
		creationFlags |= windows.CREATE_UNICODE_ENVIRONMENT
		defer procDestroyEnvironmentBlock.Call(envBlock)
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	if hideWindow {
		si.Flags = windows.STARTF_USESHOWWINDOW
		si.ShowWindow = windows.SW_HIDE
	}
	var pi windows.ProcessInformation
	r, _, callErr := procCreateProcessWithTokenW.Call(
		uintptr(primaryTok),
		0,
		uintptr(unsafe.Pointer(appNamePtr)),
		uintptr(unsafe.Pointer(&cmdLineBuf[0])),
		uintptr(creationFlags),
		envBlock,
		uintptr(unsafe.Pointer(workDirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	runtime.KeepAlive(appNamePtr)
	runtime.KeepAlive(cmdLineBuf)
	runtime.KeepAlive(workDirPtr)
	if r == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return callErr
		}
		return errors.New("CreateProcessWithTokenW failed")
	}
	if pi.Thread != 0 {
		_ = windows.CloseHandle(pi.Thread)
	}
	if pi.Process != 0 {
		_ = windows.CloseHandle(pi.Process)
	}
	return nil
}

type adminDACLOps struct {
	openHandle      func(path string, access uint32) (windows.Handle, error)
	closeHandle     func(h windows.Handle) error
	getFileAttrs    func(h windows.Handle) (uint32, error)
	getOwner        func(h windows.Handle) (*windows.SID, error)
	setSecurityInfo func(h windows.Handle, secInfo windows.SECURITY_INFORMATION, owner *windows.SID, dacl *windows.ACL) error
}

func defaultAdminDACLOps() adminDACLOps {
	return adminDACLOps{
		openHandle: func(path string, access uint32) (windows.Handle, error) {
			p16, err := windows.UTF16PtrFromString(path)
			if err != nil {
				return 0, err
			}
			// FILE_FLAG_BACKUP_SEMANTICS is required to open directory handles alongside FILE_FLAG_OPEN_REPARSE_POINT.
			return windows.CreateFile(
				p16,
				access,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
				nil,
				windows.OPEN_EXISTING,
				windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
				0,
			)
		},
		closeHandle: windows.CloseHandle,
		getFileAttrs: func(h windows.Handle) (uint32, error) {
			var fi windows.ByHandleFileInformation
			if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
				return 0, err
			}
			return fi.FileAttributes, nil
		},
		getOwner: func(h windows.Handle) (*windows.SID, error) {
			sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
			if err != nil || sd == nil {
				return nil, err
			}
			owner, _, err := sd.Owner()
			return owner, err
		},
		setSecurityInfo: func(h windows.Handle, secInfo windows.SECURITY_INFORMATION, owner *windows.SID, dacl *windows.ACL) error {
			return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, secInfo, owner, nil, dacl, nil)
		},
	}
}

func SetAdminOnlyFileDACL(path string, allowUsersReadExec bool) error {
	_ = enableCurrentProcessPrivilege("SeTakeOwnershipPrivilege")
	_ = enableCurrentProcessPrivilege("SeRestorePrivilege")
	return setAdminOnlyFileDACLWith(path, allowUsersReadExec, defaultAdminDACLOps())
}

func setAdminOnlyFileDACLWith(path string, allowUsersReadExec bool, ops adminDACLOps) error {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." {
		return fmt.Errorf("empty path for admin DACL")
	}

	canSetOwner := true
	// READ_CONTROL + FILE_READ_ATTRIBUTES are required on the handle for PROTECTED_DACL SetSecurityInfo and GetFileInformationByHandle.
	h, openErr := ops.openHandle(clean, windows.WRITE_DAC|windows.WRITE_OWNER|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if openErr != nil {
		if !errors.Is(openErr, windows.ERROR_ACCESS_DENIED) {
			return openErr
		}
		h2, err2 := ops.openHandle(clean, windows.WRITE_DAC|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
		if err2 != nil {
			return openErr
		}
		h = h2
		canSetOwner = false
	}
	defer ops.closeHandle(h)

	attrs, err := ops.getFileAttrs(h)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("refusing to modify ACL on reparse point: %s", clean)
	}
	isDir := attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0

	sddl := adminOnlySDDL(isDir, allowUsersReadExec)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse SDDL: %w", err)
	}
	defer runtime.KeepAlive(sd)
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract DACL: %w", err)
	}
	if dacl == nil {
		return fmt.Errorf("extract DACL: nil DACL")
	}

	if canSetOwner {
		adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			return fmt.Errorf("create Administrators SID: %w", err)
		}
		return ops.setSecurityInfo(
			h,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			adminsSID,
			dacl,
		)
	}

	owner, oErr := ops.getOwner(h)
	if oErr != nil || !isPrivilegedSID(owner) {
		return openErr
	}
	return ops.setSecurityInfo(
		h,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		dacl,
	)
}

type adminPathOps struct {
	driveType           func(volRoot string) uint32
	volumeFSFlags       func(volRoot string) (uint32, error)
	dosDeviceTarget     func(vol string) (string, error)
	volumeRootProtected func(volRoot string) bool
	fileAttrs           func(path string) (uint32, error)
	objectAdminOnly     func(path string) bool
	evalSymlinks        func(path string) (string, error)
}

func defaultAdminPathOps() adminPathOps {
	return adminPathOps{
		driveType:           getDriveType,
		volumeFSFlags:       getVolumeFSFlags,
		dosDeviceTarget:     queryDosDeviceTarget,
		volumeRootProtected: isVolumeRootAdminProtected,
		fileAttrs:           getFileAttributes,
		objectAdminOnly:     isObjectAdminOnly,
		evalSymlinks:        filepath.EvalSymlinks,
	}
}

func IsAdminProtectedPath(path string) bool {
	return isAdminProtectedPathWith(path, defaultAdminPathOps())
}

func isAdminProtectedPathWith(path string, ops adminPathOps) bool {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return false
	}
	clean := filepath.Clean(trimmed)
	if !verifyAdminProtectedChainWith(clean, ops) {
		return false
	}
	resolved, err := ops.evalSymlinks(clean)
	if err != nil {
		return false
	}
	resolved = filepath.Clean(resolved)
	if !strings.EqualFold(resolved, clean) && !verifyAdminProtectedChainWith(resolved, ops) {
		return false
	}
	return true
}

func readRegularFileNoReparse(path string) ([]byte, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return nil, err
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing to read reparse point: %s", path)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing to read directory: %s", path)
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxElevatedBinaryBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxElevatedBinaryBytes {
		return nil, fmt.Errorf("source executable exceeds %d MiB limit", maxElevatedBinaryBytes>>20)
	}
	return data, nil
}

func EnsureElevatedBinaryCopy(srcExe string) (string, error) {
	if !IsProcessElevated() {
		return "", fmt.Errorf("administrator privileges required to install elevated binary")
	}
	dir := ElevatedInstallDir()
	dst := ElevatedBinaryPath()
	if dir == "" || dst == "" {
		return "", fmt.Errorf("failed to resolve Program Files install directory")
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("create elevated install dir: %w", err)
	}
	if err := SetAdminOnlyFileDACL(dir, true); err != nil {
		return "", fmt.Errorf("harden elevated install dir ACL: %w", err)
	}
	src := filepath.Clean(strings.TrimSpace(srcExe))
	if src == "" || src == "." {
		return "", fmt.Errorf("empty source executable path")
	}
	if !strings.EqualFold(src, dst) {
		if _, err := os.Lstat(dst); err == nil && isReparsePoint(dst) {
			return "", fmt.Errorf("refusing to overwrite reparse point: %s", dst)
		}
		raw, err := readRegularFileNoReparse(src)
		if err != nil {
			return "", fmt.Errorf("read source executable: %w", err)
		}
		if err := WriteFileAtomicWithRenameFallback(dst, raw); err != nil {
			return "", fmt.Errorf("install elevated executable: %w", err)
		}
	}
	if err := SetAdminOnlyFileDACL(dst, true); err != nil {
		return "", fmt.Errorf("harden elevated executable ACL: %w", err)
	}
	if !IsAdminProtectedPath(dst) {
		return "", fmt.Errorf("elevated executable failed admin-protection verification: %s", dst)
	}
	return dst, nil
}

func EnsureAdminStagingDir(preferredBaseDir string) (string, error) {
	if !IsProcessElevated() {
		return "", fmt.Errorf("administrator privileges required for admin staging directory")
	}
	baseDir := ""
	if cand := filepath.Clean(strings.TrimSpace(preferredBaseDir)); cand != "" && cand != "." && IsAdminProtectedPath(cand) {
		baseDir = cand
	} else {
		elevDir := ElevatedInstallDir()
		if elevDir == "" {
			return "", fmt.Errorf("failed to resolve Program Files directory for staging")
		}
		if err := os.MkdirAll(elevDir, 0755); err != nil {
			return "", fmt.Errorf("create elevated install dir: %w", err)
		}
		if err := SetAdminOnlyFileDACL(elevDir, true); err != nil {
			return "", fmt.Errorf("harden elevated install dir ACL: %w", err)
		}
		if !IsAdminProtectedPath(elevDir) {
			return "", fmt.Errorf("elevated install dir failed admin-protection verification: %s", elevDir)
		}
		baseDir = elevDir
	}
	stagingDir := filepath.Join(baseDir, ".staging")
	if err := os.MkdirAll(stagingDir, 0700); err != nil {
		return "", fmt.Errorf("create admin staging dir: %w", err)
	}
	if err := SetAdminOnlyFileDACL(stagingDir, false); err != nil {
		return "", fmt.Errorf("harden admin staging dir ACL: %w", err)
	}
	if !IsAdminProtectedPath(stagingDir) {
		return "", fmt.Errorf("admin staging dir failed admin-protection verification: %s", stagingDir)
	}
	return stagingDir, nil
}

func composeElevatedParams(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return windows.ComposeCommandLine(args)
}

func IsUACCancelled(err error) bool {
	return errors.Is(err, ErrUACCancelled) || errors.Is(err, windows.ERROR_CANCELLED)
}

func shouldHideElevatedWindow(args []string) bool {
	for _, a := range args {
		if strings.EqualFold(a, "--tray") || strings.EqualFold(a, "--setup-vpn") {
			return true
		}
	}
	return false
}

func initCOMSTA() bool {
	if comErr := ole.CoInitializeEx(0, ole.COINIT_APARTMENTTHREADED); comErr == nil {
		return true
	} else {
		var oleErr *ole.OleError
		// S_FALSE (1) means COM was already STA-initialized on this thread and still requires a matching CoUninitialize.
		if errors.As(comErr, &oleErr) && uint32(oleErr.Code()) == 1 {
			return true
		}
	}
	return false
}

// Win32 SHELLEXECUTEINFOW (112 bytes on 64-bit, 60 bytes on 32-bit).
type shellExecuteInfoW struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIconOrMon   uintptr
	hProcess     windows.Handle
}

type elevatedWaitOps struct {
	shellExecuteEx func(sei *shellExecuteInfoW) (bool, error)
	waitSingle     func(h windows.Handle, waitMs uint32) (uint32, error)
	getExitCode    func(h windows.Handle, code *uint32) error
	closeHandle    func(h windows.Handle) error
}

func defaultElevatedWaitOps() elevatedWaitOps {
	return elevatedWaitOps{
		shellExecuteEx: shellExecuteExSTA,
		waitSingle:     windows.WaitForSingleObject,
		getExitCode:    windows.GetExitCodeProcess,
		closeHandle:    windows.CloseHandle,
	}
}

func shellExecuteExSTA(sei *shellExecuteInfoW) (bool, error) {
	type execResult struct {
		ok  bool
		err error
	}
	resCh := make(chan execResult, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		if initCOMSTA() {
			defer ole.CoUninitialize()
		}

		r, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(sei)))
		runtime.KeepAlive(sei)
		resCh <- execResult{ok: r != 0, err: callErr}
	}()
	res := <-resCh
	return res.ok, res.err
}

func timeoutToWaitMs(timeout time.Duration) uint32 {
	const maxWaitMs = int64(^uint32(0) - 1)
	ms := timeout.Milliseconds()
	if ms <= 0 {
		return 1
	}
	if ms > maxWaitMs {
		return uint32(maxWaitMs)
	}
	return uint32(ms)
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
	params := composeElevatedParams(args)
	var paramsPtr *uint16
	if params != "" {
		paramsPtr, err = windows.UTF16PtrFromString(params)
		if err != nil {
			return err
		}
	}
	dirPtr, _ := windows.UTF16PtrFromString(filepath.Dir(exePath))
	showCmd := uintptr(swNormal)
	if shouldHideElevatedWindow(args) {
		showCmd = uintptr(swHide)
	}

	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		if initCOMSTA() {
			defer ole.CoUninitialize()
		}

		r, _, callErr := procShellExecuteW.Call(
			0,
			uintptr(unsafe.Pointer(verbPtr)),
			uintptr(unsafe.Pointer(filePtr)),
			uintptr(unsafe.Pointer(paramsPtr)),
			uintptr(unsafe.Pointer(dirPtr)),
			showCmd,
		)
		runtime.KeepAlive(verbPtr)
		runtime.KeepAlive(filePtr)
		runtime.KeepAlive(paramsPtr)
		runtime.KeepAlive(dirPtr)
		if r <= 32 {
			if errors.Is(callErr, windows.ERROR_CANCELLED) {
				errCh <- fmt.Errorf("%w: %w", ErrUACCancelled, callErr)
				return
			}
			if callErr != nil && callErr != syscall.Errno(0) {
				errCh <- fmt.Errorf("UAC elevation failed (code %d): %w", r, callErr)
				return
			}
			errCh <- fmt.Errorf("UAC elevation cancelled or failed (code %d)", r)
			return
		}
		errCh <- nil
	}()
	return <-errCh
}

func LaunchElevatedWait(exePath string, timeout time.Duration, args ...string) (uint32, error) {
	return launchElevatedWaitWith(exePath, timeout, args, defaultElevatedWaitOps())
}

func launchElevatedWaitWith(exePath string, timeout time.Duration, args []string, ops elevatedWaitOps) (uint32, error) {
	if strings.TrimSpace(exePath) == "" {
		return 0, errors.New("empty executable path")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return 0, err
	}
	filePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return 0, err
	}
	params := composeElevatedParams(args)
	var paramsPtr *uint16
	if params != "" {
		paramsPtr, err = windows.UTF16PtrFromString(params)
		if err != nil {
			return 0, err
		}
	}
	dirPtr, _ := windows.UTF16PtrFromString(filepath.Dir(exePath))

	showCmd := int32(swNormal)
	if shouldHideElevatedWindow(args) {
		showCmd = int32(swHide)
	}

	sei := shellExecuteInfoW{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfoW{})),
		fMask:        seeMaskNoCloseProcess | seeMaskNoAsync | seeMaskFlagNoUI,
		lpVerb:       verbPtr,
		lpFile:       filePtr,
		lpParameters: paramsPtr,
		lpDirectory:  dirPtr,
		nShow:        showCmd,
	}

	ok, callErr := ops.shellExecuteEx(&sei)
	runtime.KeepAlive(verbPtr)
	runtime.KeepAlive(filePtr)
	runtime.KeepAlive(paramsPtr)
	runtime.KeepAlive(dirPtr)

	if !ok {
		if errors.Is(callErr, windows.ERROR_CANCELLED) {
			return 0, fmt.Errorf("%w: %w", ErrUACCancelled, callErr)
		}
		if callErr != nil && callErr != syscall.Errno(0) {
			return 0, fmt.Errorf("ShellExecuteExW failed: %w", callErr)
		}
		return 0, fmt.Errorf("ShellExecuteExW failed (hInstApp=%d)", sei.hInstApp)
	}
	if sei.hProcess == 0 {
		return 0, fmt.Errorf("ShellExecuteExW succeeded without process handle")
	}
	defer ops.closeHandle(sei.hProcess)

	ev, waitErr := ops.waitSingle(sei.hProcess, timeoutToWaitMs(timeout))
	if ev == uint32(windows.WAIT_TIMEOUT) {
		return 0, fmt.Errorf("elevated helper timed out after %v", timeout)
	}
	if ev != windows.WAIT_OBJECT_0 {
		if waitErr != nil {
			return 0, fmt.Errorf("wait elevated helper: %w", waitErr)
		}
		return 0, fmt.Errorf("wait elevated helper: unexpected wait status 0x%x", ev)
	}

	var exitCode uint32
	if err := ops.getExitCode(sei.hProcess, &exitCode); err != nil {
		return 0, fmt.Errorf("get elevated helper exit code: %w", err)
	}
	return exitCode, nil
}

func SetElevatedTrayAutostart(selfExe string) error {
	return setElevatedTrayAutostartWith(
		selfExe,
		IsProcessElevated(),
		IsAdminProtectedPath,
		currentUserSID,
		interactiveDesktopUserSID,
		registerElevatedTrayTask,
		RemoveTrayAutostartRunKeyOnly,
	)
}

func setElevatedTrayAutostartWith(
	selfExe string,
	elevated bool,
	isProtected func(string) bool,
	curSIDFn func() (string, error),
	desktopSIDFn func() (string, error),
	registerFn func(exePath, userSID string) error,
	removeRunKeyFn func(),
) error {
	if !elevated {
		return fmt.Errorf("administrator privileges required for elevated logon task")
	}
	exePath := filepath.Clean(strings.TrimSpace(selfExe))
	st, err := os.Lstat(exePath)
	if err != nil {
		return fmt.Errorf("stat elevated binary: %w", err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("elevated logon task target must be a regular file: %s", exePath)
	}
	if !isProtected(exePath) {
		return fmt.Errorf("refusing elevated logon task for non-admin-protected path: %s", exePath)
	}
	userSID, err := curSIDFn()
	if err != nil {
		return fmt.Errorf("resolve current user SID: %w", err)
	}
	if err := verifySameInteractiveUserWith(userSID, desktopSIDFn); err != nil {
		return err
	}
	if err := registerFn(exePath, userSID); err != nil {
		return err
	}
	if removeRunKeyFn != nil {
		removeRunKeyFn()
	}
	return nil
}

func registerElevatedTrayTask(exePath, userSID string) error {
	xmlText, err := buildElevatedTrayTaskXML(exePath, userSID)
	if err != nil {
		return fmt.Errorf("build task XML: %w", err)
	}
	tmpXML, err := writeSecureTempTaskXML(filepath.Dir(exePath), encodeUTF16LEWithBOM(xmlText))
	if err != nil {
		return fmt.Errorf("write task XML: %w", err)
	}
	defer os.Remove(tmpXML)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, system32Exe("schtasks.exe"), "/Create", "/TN", elevatedTrayTaskName, "/XML", tmpXML, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return formatSchtasksError("schtasks create", err, out)
	}
	return nil
}

func HasElevatedTrayAutostart() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, system32Exe("schtasks.exe"), "/Query", "/TN", elevatedTrayTaskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	return hasElevatedTrayAutostartFromOutput(err, out)
}

func hasElevatedTrayAutostartFromOutput(err error, out []byte) bool {
	if err == nil {
		return true
	}
	return !isSchtasksNotFoundError(out)
}

func RemoveElevatedTrayAutostart() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, system32Exe("schtasks.exe"), "/Delete", "/TN", elevatedTrayTaskName, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	if isSchtasksNotFoundError(out) {
		return nil
	}
	return formatSchtasksError("schtasks delete", err, out)
}

func formatSchtasksError(op string, err error, out []byte) error {
	msg := strings.TrimSpace(decodeConsoleOutput(out))
	if msg != "" {
		return fmt.Errorf("%s: %w (%s)", op, err, msg)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func isASCIIBytes(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return false
		}
	}
	return true
}

func decodeOEMBytes(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	const cpOEMCP = 1
	n, _, _ := procMultiByteToWideChar.Call(cpOEMCP, 0, uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)), 0, 0)
	if n == 0 {
		return ""
	}
	buf := make([]uint16, n)
	written, _, _ := procMultiByteToWideChar.Call(cpOEMCP, 0, uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)), uintptr(unsafe.Pointer(&buf[0])), n)
	if written == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:written])
}

func decodeConsoleOutput(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if isASCIIBytes(raw) {
		return string(raw)
	}
	if oem := decodeOEMBytes(raw); oem != "" {
		return oem
	}
	return string(raw)
}

func isSchtasksNotFoundError(raw []byte) bool {
	candidates := []string{strings.ToLower(string(raw))}
	if !isASCIIBytes(raw) {
		if oem := decodeOEMBytes(raw); oem != "" {
			candidates = append(candidates, strings.ToLower(oem))
		}
	}
	deniedPatterns := []string{
		"access is denied",
		"access denied",
		"отказано в доступе",
	}
	if s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(windows.ERROR_ACCESS_DENIED.Error()), ".")); s != "" {
		deniedPatterns = append(deniedPatterns, s)
	}
	for _, text := range candidates {
		for _, p := range deniedPatterns {
			if strings.Contains(text, p) {
				return false
			}
		}
	}
	notFoundPatterns := []string{
		"cannot find the file",
		"cannot find the path",
		"cannot find the task",
		"does not exist",
		"не удается найти указанный файл",
		"не удаётся найти указанный файл",
		"не удается найти указанный путь",
		"указанное имя задачи",
		"не существует",
	}
	for _, errno := range []windows.Errno{windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND} {
		if s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(errno.Error()), ".")); s != "" {
			notFoundPatterns = append(notFoundPatterns, s)
		}
	}
	for _, text := range candidates {
		for _, p := range notFoundPatterns {
			if strings.Contains(text, p) {
				return true
			}
		}
	}
	return false
}

func verifyAdminProtectedChain(p string) bool {
	return verifyAdminProtectedChainWith(p, defaultAdminPathOps())
}

func verifyAdminProtectedChainWith(p string, ops adminPathOps) bool {
	clean := filepath.Clean(p)
	if !filepath.IsAbs(clean) || strings.HasPrefix(clean, `\\`) {
		return false
	}
	vol := filepath.VolumeName(clean)
	if len(vol) != 2 || vol[1] != ':' {
		return false
	}
	volRoot := vol + string(filepath.Separator)
	if !isTrustedFixedVolumeWith(vol, volRoot, ops) {
		return false
	}
	if strings.EqualFold(clean, volRoot) {
		return false
	}
	if !ops.volumeRootProtected(volRoot) {
		return false
	}
	targetAttrs, err := ops.fileAttrs(clean)
	if err != nil || targetAttrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	targetIsDir := targetAttrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0

	checked := 0
	for cur := clean; !strings.EqualFold(cur, volRoot); {
		attrs, aErr := ops.fileAttrs(cur)
		if aErr != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return false
		}
		if !ops.objectAdminOnly(cur) {
			return false
		}
		checked++
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if !targetIsDir {
		return checked >= 2
	}
	return checked > 0
}

func getDriveType(volRoot string) uint32 {
	ptr, err := windows.UTF16PtrFromString(volRoot)
	if err != nil {
		return windows.DRIVE_UNKNOWN
	}
	return windows.GetDriveType(ptr)
}

func getVolumeFSFlags(volRoot string) (uint32, error) {
	ptr, err := windows.UTF16PtrFromString(volRoot)
	if err != nil {
		return 0, err
	}
	var fsFlags uint32
	if err := windows.GetVolumeInformation(ptr, nil, 0, nil, nil, &fsFlags, nil, 0); err != nil {
		return 0, err
	}
	return fsFlags, nil
}

func getFileAttributes(path string) (uint32, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.GetFileAttributes(ptr)
}

func isHarddiskDosDeviceTarget(target string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(target)), `\device\harddisk`)
}

func isSubstDriveTarget(target string) bool {
	return !isHarddiskDosDeviceTarget(target)
}

func isTrustedFixedVolumeWith(vol, volRoot string, ops adminPathOps) bool {
	if ops.driveType(volRoot) != windows.DRIVE_FIXED {
		return false
	}
	fsFlags, err := ops.volumeFSFlags(volRoot)
	if err != nil || fsFlags&windows.FILE_PERSISTENT_ACLS == 0 {
		return false
	}
	target, err := ops.dosDeviceTarget(vol)
	if err != nil || !isHarddiskDosDeviceTarget(target) {
		return false
	}
	return true
}

func queryDosDeviceTarget(vol string) (string, error) {
	if len(vol) != 2 || vol[1] != ':' {
		return "", fmt.Errorf("invalid volume name: %q", vol)
	}
	devPtr, err := windows.UTF16PtrFromString(vol)
	if err != nil {
		return "", err
	}
	size := uint32(1024)
	for {
		buf := make([]uint16, size)
		n, qErr := windows.QueryDosDevice(devPtr, &buf[0], size)
		if qErr != nil {
			if errors.Is(qErr, windows.ERROR_INSUFFICIENT_BUFFER) && size < 32768 {
				size *= 2
				continue
			}
			return "", qErr
		}
		if n == 0 {
			return "", fmt.Errorf("empty QueryDosDevice target for %s", vol)
		}
		return windows.UTF16ToString(buf[:n]), nil
	}
}

func isSubstVolume(vol string) bool {
	target, err := queryDosDeviceTarget(vol)
	if err != nil || target == "" {
		return true
	}
	return isSubstDriveTarget(target)
}

func isVolumeRootAdminProtected(volRoot string) bool {
	sd, err := windows.GetNamedSecurityInfo(
		volRoot,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || !isPrivilegedSID(owner) {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false
	}
	return daclVolumeRootIsAdminSafe(dacl)
}

func daclVolumeRootIsAdminSafe(dacl *windows.ACL) bool {
	if dacl == nil {
		return false
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return false
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			// Standard Windows C:\ grants InheritOnly Modify to Authenticated Users; children are checked individually.
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
				continue
			}
			if ace.Mask&volumeRootAdminWriteCheckMask == 0 {
				continue
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if isPrivilegedSID(sid) {
				continue
			}
			return false
		default:
			return false
		}
	}
	return true
}

func isReparsePoint(path string) bool {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return true
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func isObjectAdminOnly(path string) bool {
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || !isPrivilegedSID(owner) {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false
	}
	return daclIsAdminOnly(dacl)
}

func daclIsAdminOnly(dacl *windows.ACL) bool {
	if dacl == nil {
		return false
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return false
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if ace.Mask&adminWriteCheckMask == 0 {
				continue
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if isPrivilegedSID(sid) {
				continue
			}
			// Program Files grants inherit-only Full Control to CREATOR OWNER; only privileged accounts can create children there.
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 && sid.IsWellKnown(windows.WinCreatorOwnerSid) {
				continue
			}
			return false
		default:
			return false
		}
	}
	return true
}

func isPrivilegedSID(sid *windows.SID) bool {
	if sid == nil || !sid.IsValid() {
		return false
	}
	if sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.IsWellKnown(windows.WinLocalSystemSid) {
		return true
	}
	return strings.EqualFold(sid.String(), trustedInstallerSIDText)
}

func currentUserSID() (string, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	if tu == nil || tu.User.Sid == nil {
		return "", fmt.Errorf("empty token user SID")
	}
	return tu.User.Sid.String(), nil
}

func wtsQuerySessionString(infoClass uint32) (string, error) {
	var buf *uint16
	var bytesReturned uint32
	r, _, callErr := procWTSQuerySessionInformationW.Call(
		0,
		uintptr(wtsCurrentSession),
		uintptr(infoClass),
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&bytesReturned)),
	)
	if r == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return "", callErr
		}
		return "", errors.New("WTSQuerySessionInformationW failed")
	}
	if buf == nil {
		return "", nil
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	return windows.UTF16PtrToString(buf), nil
}

func interactiveDesktopUserSID() (string, error) {
	shellHwnd, _, _ := procGetShellWindow.Call()
	if shellHwnd != 0 {
		var shellPID uint32
		_, _, _ = procGetWindowThreadProcessId.Call(shellHwnd, uintptr(unsafe.Pointer(&shellPID)))
		if shellPID != 0 {
			hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, shellPID)
			if err != nil {
				hProc, err = windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, shellPID)
			}
			if err == nil {
				defer windows.CloseHandle(hProc)
				var shellTok windows.Token
				if err := windows.OpenProcessToken(hProc, windows.TOKEN_QUERY, &shellTok); err == nil {
					defer shellTok.Close()
					if tu, err := shellTok.GetTokenUser(); err == nil && tu != nil && tu.User.Sid != nil {
						return tu.User.Sid.String(), nil
					}
				}
			}
		}
	}

	userName, uErr := wtsQuerySessionString(wtsUserNameInfoClass)
	if uErr != nil || strings.TrimSpace(userName) == "" {
		return "", fmt.Errorf("interactive desktop user unavailable (no shell window and WTS query failed: %v)", uErr)
	}
	domainName, _ := wtsQuerySessionString(wtsDomainNameInfoClass)
	account := strings.TrimSpace(userName)
	if d := strings.TrimSpace(domainName); d != "" {
		account = d + `\` + account
	}
	sid, _, _, err := windows.LookupSID("", account)
	if err != nil || sid == nil {
		return "", fmt.Errorf("lookup interactive session account %q: %w", account, err)
	}
	return sid.String(), nil
}

func verifySameInteractiveUserWith(curSID string, desktopSIDFn func() (string, error)) error {
	curSID = strings.TrimSpace(curSID)
	if curSID == "" {
		return fmt.Errorf("empty current user SID")
	}
	deskSID, err := desktopSIDFn()
	if err != nil {
		return fmt.Errorf("cannot verify interactive desktop user (OTS UAC check): %w", err)
	}
	deskSID = strings.TrimSpace(deskSID)
	if deskSID == "" {
		return fmt.Errorf("empty interactive desktop user SID")
	}
	if !strings.EqualFold(curSID, deskSID) {
		return fmt.Errorf("OTS UAC mismatch: elevated token SID (%s) differs from interactive desktop user SID (%s); refusing to bind logon task or modify another user's autostart", curSID, deskSID)
	}
	return nil
}

func VerifySameInteractiveUser() error {
	return verifySameInteractiveUserIfElevated()
}

func verifySameInteractiveUserIfElevated() error {
	if !IsProcessElevated() {
		return nil
	}
	curSID, err := currentUserSID()
	if err != nil {
		return err
	}
	return verifySameInteractiveUserWith(curSID, interactiveDesktopUserSID)
}

func buildElevatedTrayTaskXML(exePath, userSID string) (string, error) {
	if hasControlChars(exePath) {
		return "", fmt.Errorf("executable path contains control characters")
	}
	trimmedExe := strings.TrimSpace(exePath)
	if trimmedExe == "" {
		return "", fmt.Errorf("invalid executable path for scheduled task")
	}
	if strings.Contains(trimmedExe, `"`) {
		return "", fmt.Errorf("executable path contains quotes")
	}
	exe := filepath.Clean(trimmedExe)
	if !filepath.IsAbs(exe) || strings.HasPrefix(exe, `\\`) {
		return "", fmt.Errorf("scheduled task path must be a local absolute path")
	}
	if hasControlChars(userSID) {
		return "", fmt.Errorf("user SID contains control characters")
	}
	sid := strings.TrimSpace(userSID)
	escExe, err := xmlEscape(exe)
	if err != nil {
		return "", err
	}
	escCmd := escExe
	if strings.ContainsAny(exe, " \t") {
		escCmd = `"` + escExe + `"`
	}
	escDir, err := xmlEscape(filepath.Dir(exe))
	if err != nil {
		return "", err
	}
	escSID, err := xmlEscape(sid)
	if err != nil {
		return "", err
	}

	triggerUser := ""
	principalUser := ""
	if escSID != "" {
		triggerUser = "\r\n      <UserId>" + escSID + "</UserId>"
		principalUser = "\r\n      <UserId>" + escSID + "</UserId>"
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>`+"\r\n"+
		`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">`+"\r\n"+
		`  <RegistrationInfo>`+"\r\n"+
		`    <Description>GravProxy elevated tray proxy and VPN TUN service</Description>`+"\r\n"+
		`  </RegistrationInfo>`+"\r\n"+
		`  <Triggers>`+"\r\n"+
		`    <LogonTrigger>`+"\r\n"+
		`      <Enabled>true</Enabled>%s`+"\r\n"+
		`    </LogonTrigger>`+"\r\n"+
		`  </Triggers>`+"\r\n"+
		`  <Principals>`+"\r\n"+
		`    <Principal id="Author">%s`+"\r\n"+
		`      <LogonType>InteractiveToken</LogonType>`+"\r\n"+
		`      <RunLevel>HighestAvailable</RunLevel>`+"\r\n"+
		`    </Principal>`+"\r\n"+
		`  </Principals>`+"\r\n"+
		`  <Settings>`+"\r\n"+
		`    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>`+"\r\n"+
		`    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>`+"\r\n"+
		`    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`+"\r\n"+
		`    <AllowHardTerminate>false</AllowHardTerminate>`+"\r\n"+
		`    <StartWhenAvailable>true</StartWhenAvailable>`+"\r\n"+
		`    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>`+"\r\n"+
		`    <AllowStartOnDemand>true</AllowStartOnDemand>`+"\r\n"+
		`    <Enabled>true</Enabled>`+"\r\n"+
		`    <Hidden>false</Hidden>`+"\r\n"+
		`    <RunOnlyIfIdle>false</RunOnlyIfIdle>`+"\r\n"+
		`    <WakeToRun>false</WakeToRun>`+"\r\n"+
		`    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>`+"\r\n"+
		`    <Priority>7</Priority>`+"\r\n"+
		`  </Settings>`+"\r\n"+
		`  <Actions Context="Author">`+"\r\n"+
		`    <Exec>`+"\r\n"+
		`      <Command>%s</Command>`+"\r\n"+
		`      <Arguments>--tray</Arguments>`+"\r\n"+
		`      <WorkingDirectory>%s</WorkingDirectory>`+"\r\n"+
		`    </Exec>`+"\r\n"+
		`  </Actions>`+"\r\n"+
		`</Task>`+"\r\n", triggerUser, principalUser, escCmd, escDir), nil
}

func encodeUTF16LEWithBOM(s string) []byte {
	units := utf16.Encode([]rune(s))
	buf := make([]byte, 2+len(units)*2)
	buf[0] = 0xFF
	buf[1] = 0xFE
	for i, u := range units {
		buf[2+i*2] = byte(u)
		buf[2+i*2+1] = byte(u >> 8)
	}
	return buf
}

func writeSecureTempTaskXML(dir string, content []byte) (string, error) {
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("generate task XML name: %w", err)
	}
	tmpPath := filepath.Join(dir, "gravproxy-task-"+hex.EncodeToString(rnd[:])+".xml")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := SetAdminOnlyFileDACL(tmpPath, false); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func xmlEscape(s string) (string, error) {
	var b bytes.Buffer
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		return "", err
	}
	return b.String(), nil
}

func system32Exe(name string) string {
	if sysDir, err := windows.GetSystemDirectory(); err == nil && sysDir != "" {
		return filepath.Join(sysDir, name)
	}
	return name
}

func adminOnlySDDL(isDir, allowUsersReadExec bool) string {
	switch {
	case isDir && allowUsersReadExec:
		return "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)"
	case isDir:
		return "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	case allowUsersReadExec:
		return "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)"
	default:
		return "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	}
}
