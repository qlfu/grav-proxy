package patcher

import (
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

type parsedTaskXML struct {
	XMLName  xml.Name `xml:"http://schemas.microsoft.com/windows/2004/02/mit/task Task"`
	Version  string   `xml:"version,attr"`
	Triggers struct {
		LogonTrigger struct {
			Enabled string `xml:"Enabled"`
			UserId  string `xml:"UserId"`
		} `xml:"LogonTrigger"`
	} `xml:"Triggers"`
	Principals struct {
		Principal struct {
			ID        string `xml:"id,attr"`
			UserId    string `xml:"UserId"`
			LogonType string `xml:"LogonType"`
			RunLevel  string `xml:"RunLevel"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Settings struct {
		MultipleInstancesPolicy    string `xml:"MultipleInstancesPolicy"`
		DisallowStartIfOnBatteries string `xml:"DisallowStartIfOnBatteries"`
		StopIfGoingOnBatteries     string `xml:"StopIfGoingOnBatteries"`
		AllowHardTerminate         string `xml:"AllowHardTerminate"`
		StartWhenAvailable         string `xml:"StartWhenAvailable"`
		ExecutionTimeLimit         string `xml:"ExecutionTimeLimit"`
		Enabled                    string `xml:"Enabled"`
	} `xml:"Settings"`
	Actions struct {
		Context string `xml:"Context,attr"`
		Exec    struct {
			Command          string `xml:"Command"`
			Arguments        string `xml:"Arguments"`
			WorkingDirectory string `xml:"WorkingDirectory"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

func decodeTaskXML(t *testing.T, raw string) parsedTaskXML {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(raw))
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		return input, nil
	}
	var out parsedTaskXML
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("failed to parse task XML: %v\n%s", err, raw)
	}
	return out
}

func TestTaskXMLGenerationAndSettings(t *testing.T) {
	exe := `C:\Program Files\GravProxy\GravProxy.exe`
	sid := "S-1-5-21-3623811015-3361044348-30300820-1013"
	raw, err := buildElevatedTrayTaskXML(exe, sid)
	if err != nil {
		t.Fatalf("buildElevatedTrayTaskXML failed: %v", err)
	}
	if !strings.HasPrefix(raw, `<?xml version="1.0" encoding="UTF-16"?>`) {
		t.Fatalf("expected UTF-16 XML declaration, got prefix %q", raw[:min(len(raw), 50)])
	}

	parsed := decodeTaskXML(t, raw)
	if parsed.Version != "1.2" {
		t.Fatalf("expected task version 1.2, got %q", parsed.Version)
	}
	if parsed.Triggers.LogonTrigger.Enabled != "true" {
		t.Fatalf("expected LogonTrigger Enabled=true, got %q", parsed.Triggers.LogonTrigger.Enabled)
	}
	if parsed.Triggers.LogonTrigger.UserId != sid {
		t.Fatalf("expected LogonTrigger UserId=%q, got %q", sid, parsed.Triggers.LogonTrigger.UserId)
	}
	if parsed.Principals.Principal.ID != "Author" {
		t.Fatalf("expected Principal id=Author, got %q", parsed.Principals.Principal.ID)
	}
	if parsed.Principals.Principal.UserId != sid {
		t.Fatalf("expected Principal UserId=%q, got %q", sid, parsed.Principals.Principal.UserId)
	}
	if parsed.Principals.Principal.LogonType != "InteractiveToken" {
		t.Fatalf("expected LogonType=InteractiveToken, got %q", parsed.Principals.Principal.LogonType)
	}
	if parsed.Principals.Principal.RunLevel != "HighestAvailable" {
		t.Fatalf("expected RunLevel=HighestAvailable, got %q", parsed.Principals.Principal.RunLevel)
	}
	if parsed.Settings.DisallowStartIfOnBatteries != "false" {
		t.Fatalf("expected DisallowStartIfOnBatteries=false, got %q", parsed.Settings.DisallowStartIfOnBatteries)
	}
	if parsed.Settings.StopIfGoingOnBatteries != "false" {
		t.Fatalf("expected StopIfGoingOnBatteries=false, got %q", parsed.Settings.StopIfGoingOnBatteries)
	}
	if parsed.Settings.ExecutionTimeLimit != "PT0S" {
		t.Fatalf("expected ExecutionTimeLimit=PT0S, got %q", parsed.Settings.ExecutionTimeLimit)
	}
	if parsed.Settings.MultipleInstancesPolicy != "IgnoreNew" {
		t.Fatalf("expected MultipleInstancesPolicy=IgnoreNew, got %q", parsed.Settings.MultipleInstancesPolicy)
	}
	if parsed.Settings.AllowHardTerminate != "false" {
		t.Fatalf("expected AllowHardTerminate=false, got %q", parsed.Settings.AllowHardTerminate)
	}
	if parsed.Settings.Enabled != "true" {
		t.Fatalf("expected Settings.Enabled=true, got %q", parsed.Settings.Enabled)
	}
	if parsed.Actions.Context != "Author" {
		t.Fatalf("expected Actions Context=Author, got %q", parsed.Actions.Context)
	}
	if parsed.Actions.Exec.Command != `"`+exe+`"` {
		t.Fatalf("expected quoted Command=%q, got %q", `"`+exe+`"`, parsed.Actions.Exec.Command)
	}
	if parsed.Actions.Exec.Arguments != "--tray" {
		t.Fatalf("expected Arguments=--tray, got %q", parsed.Actions.Exec.Arguments)
	}
	if parsed.Actions.Exec.WorkingDirectory != `C:\Program Files\GravProxy` {
		t.Fatalf("expected WorkingDirectory=%q, got %q", `C:\Program Files\GravProxy`, parsed.Actions.Exec.WorkingDirectory)
	}
}

func TestTaskXMLEscapingAndValidation(t *testing.T) {
	specialExe := `C:\Program Files\Grav & <Proxy> 'Test'\GravProxy.exe`
	raw, err := buildElevatedTrayTaskXML(specialExe, "")
	if err != nil {
		t.Fatalf("buildElevatedTrayTaskXML with special chars failed: %v", err)
	}
	if !strings.Contains(raw, "&amp;") || !strings.Contains(raw, "&lt;") || !strings.Contains(raw, "&gt;") {
		t.Fatalf("expected XML entities in raw output:\n%s", raw)
	}
	if strings.Contains(raw, "<UserId>") {
		t.Fatalf("expected empty userSID to omit <UserId> elements:\n%s", raw)
	}
	parsed := decodeTaskXML(t, raw)
	if parsed.Actions.Exec.Command != `"`+specialExe+`"` {
		t.Fatalf("round-trip Command mismatch: want %q, got %q", `"`+specialExe+`"`, parsed.Actions.Exec.Command)
	}

	noSpaceExe := `C:\Tools\GravProxy\GravProxy.exe`
	rawNoSpace, err := buildElevatedTrayTaskXML(noSpaceExe, "")
	if err != nil {
		t.Fatalf("buildElevatedTrayTaskXML without spaces failed: %v", err)
	}
	parsedNoSpace := decodeTaskXML(t, rawNoSpace)
	if parsedNoSpace.Actions.Exec.Command != noSpaceExe {
		t.Fatalf("expected unquoted Command for spaceless path %q, got %q", noSpaceExe, parsedNoSpace.Actions.Exec.Command)
	}

	invalidPaths := []string{
		"",
		"   ",
		"GravProxy.exe",
		`relative\GravProxy.exe`,
		`\\evil-server\share\GravProxy.exe`,
		`C:\Program Files\"GravProxy"\GravProxy.exe`,
		"C:\\Program Files\\GravProxy\\GravProxy.exe\n</Command><Command>calc.exe",
		"C:\\Program Files\\GravProxy\\GravProxy.exe\r",
		"C:\\Program Files\\GravProxy\\GravProxy.exe\x00",
	}
	for _, p := range invalidPaths {
		if _, err := buildElevatedTrayTaskXML(p, "S-1-5-21-1-2-3-1001"); err == nil {
			t.Fatalf("expected error for invalid task path %q", p)
		}
	}
	if _, err := buildElevatedTrayTaskXML(`C:\Program Files\GravProxy\GravProxy.exe`, "S-1-5-21\n<Inject/>"); err == nil {
		t.Fatal("expected error for SID containing control characters")
	}
}

func TestTaskXMLUTF16LEEncoding(t *testing.T) {
	sample, err := buildElevatedTrayTaskXML(`C:\Program Files\ГравПрокси\GravProxy.exe`, "S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatalf("buildElevatedTrayTaskXML failed: %v", err)
	}
	encoded := encodeUTF16LEWithBOM(sample)
	if len(encoded) < 2 || encoded[0] != 0xFF || encoded[1] != 0xFE {
		t.Fatalf("expected UTF-16LE BOM 0xFF 0xFE, got %x", encoded[:min(len(encoded), 4)])
	}
	body := encoded[2:]
	if len(body)%2 != 0 {
		t.Fatalf("expected even UTF-16 byte length, got %d", len(body))
	}
	u16 := make([]uint16, len(body)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(body[i*2:])
	}
	decoded := string(utf16.Decode(u16))
	if decoded != sample {
		t.Fatalf("UTF-16LE round-trip mismatch: len want=%d got=%d", len(sample), len(decoded))
	}
}

func TestElevatedInstallDirAndBinaryPath(t *testing.T) {
	dir := ElevatedInstallDir()
	bin := ElevatedBinaryPath()
	if dir == "" || bin == "" {
		t.Fatalf("expected non-empty elevated install paths, got dir=%q bin=%q", dir, bin)
	}
	if !filepath.IsAbs(dir) || !strings.EqualFold(filepath.Base(dir), "GravProxy") {
		t.Fatalf("unexpected ElevatedInstallDir: %q", dir)
	}
	if !strings.EqualFold(bin, filepath.Join(dir, "GravProxy.exe")) {
		t.Fatalf("unexpected ElevatedBinaryPath: %q (dir=%q)", bin, dir)
	}
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		if strings.HasPrefix(strings.ToLower(dir), strings.ToLower(filepath.Clean(localAppData))) {
			t.Fatalf("ElevatedInstallDir must not be inside LOCALAPPDATA: %q", dir)
		}
	}
	if tmp := strings.TrimSpace(os.TempDir()); tmp != "" {
		if strings.HasPrefix(strings.ToLower(dir), strings.ToLower(filepath.Clean(tmp))) {
			t.Fatalf("ElevatedInstallDir must not be inside TEMP: %q", dir)
		}
	}
}

func TestAdminProtectedPathChecks(t *testing.T) {
	tmpDir := t.TempDir()
	tmpExe := filepath.Join(tmpDir, "GravProxy.exe")
	if err := os.WriteFile(tmpExe, []byte("MZ"), 0644); err != nil {
		t.Fatalf("write temp exe: %v", err)
	}

	mustReject := []string{
		"",
		"   ",
		"GravProxy.exe",
		`\\localhost\C$\Windows\System32\cmd.exe`,
		`C:\`,
		tmpDir,
		tmpExe,
		filepath.Join(ElevatedInstallDir(), "definitely-does-not-exist-gravproxy-test.exe"),
	}
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		mustReject = append(mustReject, localAppData)
	}
	for _, p := range mustReject {
		if IsAdminProtectedPath(p) {
			t.Fatalf("IsAdminProtectedPath(%q) = true, want false", p)
		}
	}

	sysDir, err := windows.GetSystemDirectory()
	if err != nil || sysDir == "" {
		t.Fatalf("GetSystemDirectory failed: %v", err)
	}
	cmdExe := filepath.Join(sysDir, "cmd.exe")
	if !IsAdminProtectedPath(cmdExe) {
		t.Fatalf("IsAdminProtectedPath(%q) = false, want true", cmdExe)
	}
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err == nil && pf != "" {
		if !IsAdminProtectedPath(pf) {
			t.Fatalf("IsAdminProtectedPath(%q) = false, want true", pf)
		}
	}
}

func TestAdminOnlySDDLAndDACLValidation(t *testing.T) {
	if daclIsAdminOnly(nil) {
		t.Fatal("nil DACL must be rejected")
	}

	cases := []struct {
		name string
		sddl string
		want bool
	}{
		{"dir_users_rx", adminOnlySDDL(true, true), true},
		{"dir_admins_only", adminOnlySDDL(true, false), true},
		{"file_users_rx", adminOnlySDDL(false, true), true},
		{"file_admins_only", adminOnlySDDL(false, false), true},
		{"program_files_creator_owner_io", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)(A;OICIIO;FA;;;CO)", true},
		{"users_write_rejected", "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;BU)", false},
		{"users_delete_rejected", "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;SD;;;BU)", false},
		{"everyone_write_dac_rejected", "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;WD;;;WD)", false},
		{"authenticated_users_modify_rejected", "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;AU)", false},
		{"users_inherit_only_full_rejected", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FA;;;BU)", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatalf("SecurityDescriptorFromString(%q) failed: %v", tc.sddl, err)
			}
			dacl, _, err := sd.DACL()
			if err != nil || dacl == nil {
				t.Fatalf("sd.DACL() failed: dacl=%v err=%v", dacl, err)
			}
			got := daclIsAdminOnly(dacl)
			if got != tc.want {
				t.Fatalf("daclIsAdminOnly(%q) = %v, want %v", tc.sddl, got, tc.want)
			}
		})
	}
}

func TestElevatedAutostartRejectsUnprotectedPaths(t *testing.T) {
	tmpExe := filepath.Join(t.TempDir(), "GravProxy.exe")
	if err := os.WriteFile(tmpExe, []byte("MZ"), 0644); err != nil {
		t.Fatalf("write temp exe: %v", err)
	}
	if err := SetElevatedTrayAutostart(tmpExe); err == nil {
		t.Fatal("expected SetElevatedTrayAutostart to reject user-writable path")
	}
	if pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err == nil && pf != "" {
		if err := SetElevatedTrayAutostart(pf); err == nil {
			t.Fatal("expected SetElevatedTrayAutostart to reject directory path")
		}
	}
	if err := SetAdminOnlyFileDACL("", true); err == nil {
		t.Fatal("expected SetAdminOnlyFileDACL to reject empty path")
	}
	if err := SetAdminOnlyFileDACL(filepath.Join(t.TempDir(), "missing.exe"), true); err == nil {
		t.Fatal("expected SetAdminOnlyFileDACL to reject missing path")
	}
}

func TestAdminStagingRejectsNonElevatedOrUnprotected(t *testing.T) {
	if !IsProcessElevated() {
		if _, err := EnsureElevatedBinaryCopy(filepath.Join(t.TempDir(), "GravProxy.exe")); err == nil {
			t.Fatal("expected EnsureElevatedBinaryCopy to fail when non-elevated")
		}
		if _, err := EnsureAdminStagingDir(t.TempDir()); err == nil {
			t.Fatal("expected EnsureAdminStagingDir to fail when non-elevated")
		}
	}
	sid, err := currentUserSID()
	if err != nil || !strings.HasPrefix(sid, "S-1-") {
		t.Fatalf("expected valid current user SID, got %q err=%v", sid, err)
	}
}

func TestLaunchElevatedArgQuoting(t *testing.T) {
	if got := composeElevatedParams(nil); got != "" {
		t.Fatalf("composeElevatedParams(nil) = %q, want empty", got)
	}

	args := []string{"--tray", "", `C:\My Dir\`, `a"b`, `trailing\\`, `flag with "quoted" value`}
	composed := composeElevatedParams(args)
	u16, err := windows.UTF16PtrFromString("GravProxy.exe " + composed)
	if err != nil {
		t.Fatal(err)
	}
	var argc int32
	argv, err := windows.CommandLineToArgv(u16, &argc)
	if err != nil {
		t.Fatalf("CommandLineToArgv failed for %q: %v", composed, err)
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(argv))))

	if int(argc) != len(args)+1 {
		t.Fatalf("argc = %d, want %d (composed=%q)", argc, len(args)+1, composed)
	}
	for i, want := range args {
		got := windows.UTF16ToString(argv[i+1][:])
		if got != want {
			t.Fatalf("arg[%d] round-trip mismatch: got %q, want %q (composed=%q)", i, got, want, composed)
		}
	}
}

func TestRemoveElevatedTrayAutostartErrorClassification(t *testing.T) {
	if !isSchtasksNotFoundError([]byte("ERROR: The system cannot find the file specified.\r\n")) {
		t.Fatal("expected English file-not-found to be ignored")
	}
	if !isSchtasksNotFoundError([]byte("ERROR: The specified task name \"GravProxyTray\" does not exist in the system.\r\n")) {
		t.Fatal("expected English task-does-not-exist to be ignored")
	}
	if !isSchtasksNotFoundError([]byte("Ошибка: Не удается найти указанный файл.\r\n")) {
		t.Fatal("expected Russian file-not-found to be ignored")
	}
	if isSchtasksNotFoundError([]byte("ERROR: Access is denied.\r\n")) {
		t.Fatal("Access is denied must NOT be ignored")
	}
	if isSchtasksNotFoundError([]byte("Ошибка: Отказано в доступе.\r\n")) {
		t.Fatal("Russian Access Denied must NOT be ignored")
	}
	if isSchtasksNotFoundError([]byte("ERROR: Unexpected failure.\r\n")) {
		t.Fatal("unknown schtasks error must NOT be ignored")
	}
}

func TestHasElevatedTrayAutostartFromOutput(t *testing.T) {
	exitErr := errors.New("exit status 1")
	cases := []struct {
		name string
		err  error
		out  []byte
		want bool
	}{
		{"success_with_output", nil, []byte("TaskName: \\GravProxyTray\r\n"), true},
		{"success_empty_output", nil, nil, true},
		{"english_access_denied", exitErr, []byte("ERROR: Access is denied.\r\n"), true},
		{"russian_access_denied", exitErr, []byte("Ошибка: Отказано в доступе.\r\n"), true},
		{"unknown_error_fails_safe", exitErr, []byte("ERROR: Unexpected failure.\r\n"), true},
		{"english_file_not_found", exitErr, []byte("ERROR: The system cannot find the file specified.\r\n"), false},
		{"english_task_not_exist", exitErr, []byte("ERROR: The specified task name \"GravProxyTray\" does not exist in the system.\r\n"), false},
		{"russian_file_not_found", exitErr, []byte("Ошибка: Не удается найти указанный файл.\r\n"), false},
		{"russian_file_not_found_yo", exitErr, []byte("Ошибка: Не удаётся найти указанный файл.\r\n"), false},
		{"russian_task_not_exist", exitErr, []byte("Ошибка: Указанное имя задачи \"GravProxyTray\" не существует в системе.\r\n"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasElevatedTrayAutostartFromOutput(tc.err, tc.out); got != tc.want {
				t.Fatalf("hasElevatedTrayAutostartFromOutput(%v, %q) = %v, want %v", tc.err, tc.out, got, tc.want)
			}
		})
	}
}

func TestVolumeRootDACLAndSubstDetection(t *testing.T) {
	if daclVolumeRootIsAdminSafe(nil) {
		t.Fatal("nil volume root DACL must be rejected")
	}

	cases := []struct {
		name string
		sddl string
		want bool
	}{
		{
			name: "standard_windows_c_root",
			sddl: "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;;0x4;;;AU)(A;OICIIO;0xe0010000;;;AU)",
			want: true,
		},
		{
			name: "non_admin_delete_child_rejected",
			sddl: "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x40;;;BU)",
			want: false,
		},
		{
			name: "non_admin_delete_rejected",
			sddl: "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;SD;;;AU)",
			want: false,
		},
		{
			name: "non_admin_write_dac_rejected",
			sddl: "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;WD;;;WD)",
			want: false,
		},
		{
			name: "non_admin_write_owner_rejected",
			sddl: "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;WO;;;BU)",
			want: false,
		},
		{
			name: "non_admin_generic_all_rejected",
			sddl: "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;GA;;;BU)",
			want: false,
		},
		{
			name: "non_admin_generic_write_rejected",
			sddl: "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;GW;;;AU)",
			want: false,
		},
		{
			name: "non_admin_write_data_on_root_rejected",
			sddl: "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x2;;;BU)",
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatalf("SecurityDescriptorFromString(%q) failed: %v", tc.sddl, err)
			}
			dacl, _, err := sd.DACL()
			if err != nil || dacl == nil {
				t.Fatalf("sd.DACL() failed: dacl=%v err=%v", dacl, err)
			}
			if got := daclVolumeRootIsAdminSafe(dacl); got != tc.want {
				t.Fatalf("daclVolumeRootIsAdminSafe(%q) = %v, want %v", tc.sddl, got, tc.want)
			}
		})
	}

	if !isHarddiskDosDeviceTarget(`\Device\HarddiskVolume3`) {
		t.Fatal(`expected \Device\HarddiskVolume3 to be accepted`)
	}
	for _, rejected := range []string{
		"",
		`\??\C:\Users\Test`,
		`\Device\LanmanRedirector\srv\share`,
		`\Device\WebDavRedirector\srv\share`,
		`\Device\CdRom0`,
	} {
		if isHarddiskDosDeviceTarget(rejected) {
			t.Fatalf("expected %q to be rejected as non-harddisk device", rejected)
		}
		if !isSubstDriveTarget(rejected) {
			t.Fatalf("expected isSubstDriveTarget(%q) = true", rejected)
		}
	}
	if isSubstDriveTarget(`\Device\HarddiskVolume3`) {
		t.Fatal(`expected \Device\HarddiskVolume3 not to be classified as subst drive`)
	}
	if !isSubstVolume("") || !isSubstVolume("invalid") {
		t.Fatal("invalid volume names must fail closed as subst")
	}
}

func TestAdminProtectedPathVolumeAndRootChecks(t *testing.T) {
	baseOps := func() adminPathOps {
		return adminPathOps{
			driveType:           func(string) uint32 { return windows.DRIVE_FIXED },
			volumeFSFlags:       func(string) (uint32, error) { return windows.FILE_PERSISTENT_ACLS, nil },
			dosDeviceTarget:     func(string) (string, error) { return `\Device\HarddiskVolume3`, nil },
			volumeRootProtected: func(string) bool { return true },
			fileAttrs: func(p string) (uint32, error) {
				if strings.HasSuffix(strings.ToLower(p), ".exe") {
					return windows.FILE_ATTRIBUTE_ARCHIVE, nil
				}
				return windows.FILE_ATTRIBUTE_DIRECTORY, nil
			},
			objectAdminOnly: func(string) bool { return true },
			evalSymlinks:    func(p string) (string, error) { return p, nil },
		}
	}

	if !isAdminProtectedPathWith(`C:\Program Files\GravProxy\GravProxy.exe`, baseOps()) {
		t.Fatal("expected valid protected exe under Program Files to pass")
	}
	if !isAdminProtectedPathWith(`C:\Program Files\GravProxy`, baseOps()) {
		t.Fatal("expected valid protected dir under Program Files to pass")
	}
	if !isAdminProtectedPathWith(`C:\Program Files`, baseOps()) {
		t.Fatal("expected valid top-level dir C:\\Program Files to pass")
	}

	// File directly in volume root must be rejected (checked == 1 < 2).
	if isAdminProtectedPathWith(`C:\GravProxy.exe`, baseOps()) {
		t.Fatal("file directly in volume root C:\\GravProxy.exe must be rejected")
	}

	// Non-DRIVE_FIXED (SMB/WebDAV/USB) must be rejected.
	for _, dt := range []uint32{windows.DRIVE_REMOTE, windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM, windows.DRIVE_RAMDISK} {
		ops := baseOps()
		ops.driveType = func(string) uint32 { return dt }
		if isAdminProtectedPathWith(`C:\Program Files\GravProxy\GravProxy.exe`, ops) {
			t.Fatalf("driveType=%d must be rejected", dt)
		}
	}

	// Missing FILE_PERSISTENT_ACLS (FAT32/exFAT) must be rejected.
	opsNoACL := baseOps()
	opsNoACL.volumeFSFlags = func(string) (uint32, error) { return 0, nil }
	if isAdminProtectedPathWith(`C:\Program Files\GravProxy\GravProxy.exe`, opsNoACL) {
		t.Fatal("volume without FILE_PERSISTENT_ACLS must be rejected")
	}

	// Non-Harddisk QueryDosDevice target must be rejected.
	for _, dev := range []string{`\??\C:\Subst`, `\Device\LanmanRedirector\host\share`, `\Device\WebDavRedirector\host\share`} {
		opsDev := baseOps()
		opsDev.dosDeviceTarget = func(string) (string, error) { return dev, nil }
		if isAdminProtectedPathWith(`C:\Program Files\GravProxy\GravProxy.exe`, opsDev) {
			t.Fatalf("DOS device target %q must be rejected", dev)
		}
	}
}

func TestReadRegularFileNoReparse(t *testing.T) {
	tmp := t.TempDir()
	regFile := filepath.Join(tmp, "sample.bin")
	want := []byte("MZ-regular-binary-content")
	if err := os.WriteFile(regFile, want, 0644); err != nil {
		t.Fatal(err)
	}
	got, err := readRegularFileNoReparse(regFile)
	if err != nil || string(got) != string(want) {
		t.Fatalf("readRegularFileNoReparse regular file: got=%q err=%v", got, err)
	}

	if _, err := readRegularFileNoReparse(tmp); err == nil {
		t.Fatal("expected readRegularFileNoReparse to reject directory")
	}

	targetDir := filepath.Join(tmp, "target")
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(tmp, "junc")
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", junction, targetDir).CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
	}
	if _, err := readRegularFileNoReparse(junction); err == nil || !strings.Contains(strings.ToLower(err.Error()), "reparse") {
		t.Fatalf("expected reparse point rejection on junction, got err=%v", err)
	}
}

func TestSetElevatedTrayAutostartOTSUAC(t *testing.T) {
	tmpExe := filepath.Join(t.TempDir(), "GravProxy.exe")
	if err := os.WriteFile(tmpExe, []byte("MZ"), 0644); err != nil {
		t.Fatal(err)
	}

	registered := false
	removedRun := false
	err := setElevatedTrayAutostartWith(
		tmpExe,
		true,
		func(string) bool { return true },
		func() (string, error) { return "S-1-5-21-1-2-3-500", nil },
		func() (string, error) { return "S-1-5-21-1-2-3-1001", nil },
		func(string, string) error { registered = true; return nil },
		func() { removedRun = true },
	)
	if err == nil || !strings.Contains(err.Error(), "OTS UAC") {
		t.Fatalf("expected OTS UAC mismatch error, got %v", err)
	}
	if registered || removedRun {
		t.Fatalf("must not register task or touch HKCU\\Run on OTS UAC mismatch: reg=%v run=%v", registered, removedRun)
	}

	err = setElevatedTrayAutostartWith(
		tmpExe,
		true,
		func(string) bool { return true },
		func() (string, error) { return "S-1-5-21-1-2-3-1001", nil },
		func() (string, error) { return "", errors.New("no session") },
		func(string, string) error { registered = true; return nil },
		func() { removedRun = true },
	)
	if err == nil || registered || removedRun {
		t.Fatalf("expected fail-closed when desktop user SID unavailable: err=%v reg=%v run=%v", err, registered, removedRun)
	}

	err = setElevatedTrayAutostartWith(
		tmpExe,
		true,
		func(string) bool { return true },
		func() (string, error) { return "S-1-5-21-1-2-3-1001", nil },
		func() (string, error) { return "S-1-5-21-1-2-3-1001", nil },
		func(string, string) error { registered = true; return nil },
		func() { removedRun = true },
	)
	if err != nil || !registered || !removedRun {
		t.Fatalf("expected matching SIDs to succeed: err=%v reg=%v run=%v", err, registered, removedRun)
	}
}

func TestSetAdminOnlyFileDACLHandleBasedAndReparseRejection(t *testing.T) {
	t.Run("real junction rejected", func(t *testing.T) {
		tmp := t.TempDir()
		target := filepath.Join(tmp, "target")
		if err := os.MkdirAll(target, 0755); err != nil {
			t.Fatal(err)
		}
		junction := filepath.Join(tmp, "junc")
		if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil {
			t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
		}
		err := SetAdminOnlyFileDACL(junction, true)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "reparse") {
			t.Fatalf("expected SetAdminOnlyFileDACL to reject junction as reparse point, got %v", err)
		}
	})

	t.Run("reparse attribute on open handle blocks SetSecurityInfo", func(t *testing.T) {
		setCalled := false
		ops := adminDACLOps{
			openHandle:   func(string, uint32) (windows.Handle, error) { return 42, nil },
			closeHandle:  func(windows.Handle) error { return nil },
			getFileAttrs: func(windows.Handle) (uint32, error) { return windows.FILE_ATTRIBUTE_REPARSE_POINT, nil },
			setSecurityInfo: func(windows.Handle, windows.SECURITY_INFORMATION, *windows.SID, *windows.ACL) error {
				setCalled = true
				return nil
			},
		}
		err := setAdminOnlyFileDACLWith(`C:\Program Files\GravProxy\GravProxy.exe`, true, ops)
		if err == nil || setCalled {
			t.Fatalf("expected reparse rejection without calling SetSecurityInfo: err=%v setCalled=%v", err, setCalled)
		}
	})

	t.Run("WRITE_OWNER fallback requires privileged existing owner", func(t *testing.T) {
		adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			t.Fatal(err)
		}
		worldSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
		if err != nil {
			t.Fatal(err)
		}

		makeFallbackOps := func(owner *windows.SID, gotSecInfo *windows.SECURITY_INFORMATION) adminDACLOps {
			return adminDACLOps{
				openHandle: func(_ string, access uint32) (windows.Handle, error) {
					if access&windows.WRITE_OWNER != 0 {
						return 0, windows.ERROR_ACCESS_DENIED
					}
					return 77, nil
				},
				closeHandle:  func(windows.Handle) error { return nil },
				getFileAttrs: func(windows.Handle) (uint32, error) { return windows.FILE_ATTRIBUTE_ARCHIVE, nil },
				getOwner:     func(windows.Handle) (*windows.SID, error) { return owner, nil },
				setSecurityInfo: func(_ windows.Handle, secInfo windows.SECURITY_INFORMATION, o *windows.SID, dacl *windows.ACL) error {
					if o != nil || dacl == nil {
						t.Fatalf("expected nil owner and non-nil dacl on WRITE_DAC fallback")
					}
					*gotSecInfo = secInfo
					return nil
				},
			}
		}

		var secInfo windows.SECURITY_INFORMATION
		if err := setAdminOnlyFileDACLWith(`C:\Program Files\GravProxy\GravProxy.exe`, true, makeFallbackOps(adminSID, &secInfo)); err != nil {
			t.Fatalf("expected WRITE_DAC fallback to succeed for privileged owner, got %v", err)
		}
		if secInfo&windows.OWNER_SECURITY_INFORMATION != 0 || secInfo&windows.DACL_SECURITY_INFORMATION == 0 {
			t.Fatalf("unexpected security info mask on fallback: 0x%x", secInfo)
		}

		secInfo = 0
		if err := setAdminOnlyFileDACLWith(`C:\Program Files\GravProxy\GravProxy.exe`, true, makeFallbackOps(worldSID, &secInfo)); err == nil || secInfo != 0 {
			t.Fatalf("expected WRITE_DAC fallback to fail when owner is non-privileged: err=%v secInfo=0x%x", err, secInfo)
		}
	})
}

func TestCheckUpdateElevationWithAndDeElevateHook(t *testing.T) {
	elevDir := `C:\Program Files\GravProxy`
	elevBin := `C:\Program Files\GravProxy\GravProxy.exe`
	absent := func(string) bool { return false }
	present := func(p string) bool { return strings.EqualFold(p, elevBin) }

	if err := checkUpdateElevationWith(elevBin, true, elevDir, elevBin, present); err != nil {
		t.Fatalf("elevated process must pass CheckUpdateElevation: %v", err)
	}
	if err := checkUpdateElevationWith(elevBin, false, elevDir, elevBin, absent); err == nil {
		t.Fatal("non-elevated exe inside Program Files must fail CheckUpdateElevation")
	}
	if err := checkUpdateElevationWith(`C:\Users\Alice\Downloads\GravProxy.exe`, false, elevDir, elevBin, present); err == nil {
		t.Fatal("non-elevated exe outside Program Files must fail when ElevatedBinaryPath exists")
	}
	if err := checkUpdateElevationWith(`C:\Program Files\GravProxy2\GravProxy.exe`, false, elevDir, elevBin, absent); err != nil {
		t.Fatalf("sibling dir with absent elevated binary must pass: %v", err)
	}

	if err := startProcessDeElevatedImpl(false, "   "); err == nil {
		t.Fatal("expected startProcessDeElevatedImpl to reject empty executable path")
	}

	orig := startProcessDeElevatedFn
	t.Cleanup(func() { startProcessDeElevatedFn = orig })
	var gotExe string
	var gotArgs []string
	var gotHide bool
	startProcessDeElevatedFn = func(hide bool, exe string, args ...string) error {
		gotHide = hide
		gotExe = exe
		gotArgs = append([]string(nil), args...)
		return nil
	}
	if err := StartProcessDeElevated(true, `C:\App\test.exe`, "--a", "b"); err != nil {
		t.Fatalf("StartProcessDeElevated hook failed: %v", err)
	}
	if !gotHide || gotExe != `C:\App\test.exe` || len(gotArgs) != 2 || gotArgs[0] != "--a" || gotArgs[1] != "b" {
		t.Fatalf("unexpected hook args: hide=%v exe=%q args=%v", gotHide, gotExe, gotArgs)
	}
}

func TestFormatSchtasksErrorDecodesConsoleOutput(t *testing.T) {
	baseErr := errors.New("exit status 1")
	got := formatSchtasksError("schtasks create", baseErr, []byte("ERROR: Access is denied.\r\n"))
	if !errors.Is(got, baseErr) || !strings.Contains(got.Error(), "schtasks create:") || !strings.Contains(got.Error(), "Access is denied.") {
		t.Fatalf("unexpected formatted schtasks error: %v", got)
	}
	gotEmpty := formatSchtasksError("schtasks create", baseErr, []byte("   \r\n"))
	if !errors.Is(gotEmpty, baseErr) || strings.Contains(gotEmpty.Error(), "()") {
		t.Fatalf("unexpected empty-output schtasks error: %v", gotEmpty)
	}
}

func TestShellExecuteInfoWLayout(t *testing.T) {
	var sei shellExecuteInfoW
	ptrSize := unsafe.Sizeof(uintptr(0))
	switch ptrSize {
	case 8:
		if got := unsafe.Sizeof(sei); got != 112 {
			t.Fatalf("sizeof(shellExecuteInfoW) = %d, want 112 on 64-bit", got)
		}
		if got := unsafe.Offsetof(sei.hInstApp); got != 56 {
			t.Fatalf("offsetof(hInstApp) = %d, want 56 on 64-bit", got)
		}
		if got := unsafe.Offsetof(sei.hProcess); got != 104 {
			t.Fatalf("offsetof(hProcess) = %d, want 104 on 64-bit", got)
		}
	case 4:
		if got := unsafe.Sizeof(sei); got != 60 {
			t.Fatalf("sizeof(shellExecuteInfoW) = %d, want 60 on 32-bit", got)
		}
		if got := unsafe.Offsetof(sei.hInstApp); got != 32 {
			t.Fatalf("offsetof(hInstApp) = %d, want 32 on 32-bit", got)
		}
		if got := unsafe.Offsetof(sei.hProcess); got != 56 {
			t.Fatalf("offsetof(hProcess) = %d, want 56 on 32-bit", got)
		}
	default:
		t.Fatalf("unexpected pointer size: %d", ptrSize)
	}
}

func TestShouldHideElevatedWindow(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want bool
	}{
		{"nil", nil, false},
		{"empty", []string{}, false},
		{"gui_arg", []string{"--gui"}, false},
		{"partial_match_rejected", []string{"--setup-vpn-extra"}, false},
		{"tray", []string{"--tray"}, true},
		{"setup_vpn", []string{"--setup-vpn"}, true},
		{"setup_vpn_case_insensitive", []string{"--Setup-VPN"}, true},
		{"tray_with_other_args", []string{"--foo", "--tray"}, true},
		{"setup_vpn_with_other_args", []string{"--foo", "--setup-vpn", "bar"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldHideElevatedWindow(tc.args); got != tc.want {
				t.Fatalf("shouldHideElevatedWindow(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

func TestIsUACCancelled(t *testing.T) {
	if !IsUACCancelled(ErrUACCancelled) {
		t.Fatal("expected IsUACCancelled(ErrUACCancelled) = true")
	}
	if !IsUACCancelled(fmt.Errorf("elevate: %w", ErrUACCancelled)) {
		t.Fatal("expected IsUACCancelled(wrapped ErrUACCancelled) = true")
	}
	if !IsUACCancelled(windows.ERROR_CANCELLED) {
		t.Fatal("expected IsUACCancelled(ERROR_CANCELLED) = true")
	}
	if !IsUACCancelled(fmt.Errorf("shell32: %w", windows.ERROR_CANCELLED)) {
		t.Fatal("expected IsUACCancelled(wrapped ERROR_CANCELLED) = true")
	}
	if IsUACCancelled(nil) {
		t.Fatal("expected IsUACCancelled(nil) = false")
	}
	if IsUACCancelled(errors.New("unrelated")) {
		t.Fatal("expected IsUACCancelled(unrelated) = false")
	}
	if IsUACCancelled(windows.ERROR_ACCESS_DENIED) {
		t.Fatal("expected IsUACCancelled(ERROR_ACCESS_DENIED) = false")
	}
}

func TestLaunchElevatedWaitWith(t *testing.T) {
	const exe = `C:\Program Files\GravProxy\GravProxy.exe`
	const fakeHandle = windows.Handle(0x1234)
	wantMask := uint32(seeMaskNoCloseProcess | seeMaskNoAsync | seeMaskFlagNoUI)

	t.Run("success hidden setup-vpn default timeout", func(t *testing.T) {
		var gotWaitMs uint32
		var closed windows.Handle
		ops := elevatedWaitOps{
			shellExecuteEx: func(sei *shellExecuteInfoW) (bool, error) {
				if sei.cbSize != uint32(unsafe.Sizeof(shellExecuteInfoW{})) {
					t.Fatalf("cbSize = %d, want %d", sei.cbSize, unsafe.Sizeof(shellExecuteInfoW{}))
				}
				if sei.fMask != wantMask {
					t.Fatalf("fMask = 0x%x, want 0x%x", sei.fMask, wantMask)
				}
				if got := windows.UTF16PtrToString(sei.lpVerb); got != "runas" {
					t.Fatalf("lpVerb = %q, want runas", got)
				}
				if got := windows.UTF16PtrToString(sei.lpFile); got != exe {
					t.Fatalf("lpFile = %q, want %q", got, exe)
				}
				if got := windows.UTF16PtrToString(sei.lpParameters); got != "--setup-vpn" {
					t.Fatalf("lpParameters = %q, want --setup-vpn", got)
				}
				if got := windows.UTF16PtrToString(sei.lpDirectory); got != `C:\Program Files\GravProxy` {
					t.Fatalf("lpDirectory = %q", got)
				}
				if sei.nShow != swHide {
					t.Fatalf("nShow = %d, want %d", sei.nShow, swHide)
				}
				sei.hProcess = fakeHandle
				return true, nil
			},
			waitSingle: func(h windows.Handle, waitMs uint32) (uint32, error) {
				if h != fakeHandle {
					t.Fatalf("wait handle = %v, want %v", h, fakeHandle)
				}
				gotWaitMs = waitMs
				return windows.WAIT_OBJECT_0, nil
			},
			getExitCode: func(h windows.Handle, code *uint32) error {
				*code = 0
				return nil
			},
			closeHandle: func(h windows.Handle) error {
				closed = h
				return nil
			},
		}
		code, err := launchElevatedWaitWith(exe, 0, []string{"--setup-vpn"}, ops)
		if err != nil || code != 0 {
			t.Fatalf("got code=%d err=%v, want 0 nil", code, err)
		}
		if gotWaitMs != 30000 {
			t.Fatalf("default waitMs = %d, want 30000", gotWaitMs)
		}
		if closed != fakeHandle {
			t.Fatalf("closed handle = %v, want %v", closed, fakeHandle)
		}
	})

	t.Run("success normal window non-zero exit code", func(t *testing.T) {
		var gotShow int32
		var gotWaitMs uint32
		ops := elevatedWaitOps{
			shellExecuteEx: func(sei *shellExecuteInfoW) (bool, error) {
				gotShow = sei.nShow
				sei.hProcess = fakeHandle
				return true, nil
			},
			waitSingle: func(_ windows.Handle, waitMs uint32) (uint32, error) {
				gotWaitMs = waitMs
				return windows.WAIT_OBJECT_0, nil
			},
			getExitCode: func(_ windows.Handle, code *uint32) error {
				*code = 7
				return nil
			},
			closeHandle: func(windows.Handle) error { return nil },
		}
		code, err := launchElevatedWaitWith(exe, 5*time.Second, []string{"--gui"}, ops)
		if err != nil || code != 7 {
			t.Fatalf("got code=%d err=%v, want 7 nil", code, err)
		}
		if gotShow != swNormal || gotWaitMs != 5000 {
			t.Fatalf("got show=%d waitMs=%d, want %d 5000", gotShow, gotWaitMs, swNormal)
		}
	})

	t.Run("uac cancelled wraps ErrUACCancelled", func(t *testing.T) {
		ops := elevatedWaitOps{
			shellExecuteEx: func(*shellExecuteInfoW) (bool, error) {
				return false, windows.ERROR_CANCELLED
			},
		}
		_, err := launchElevatedWaitWith(exe, time.Second, []string{"--setup-vpn"}, ops)
		if !IsUACCancelled(err) || !errors.Is(err, ErrUACCancelled) || !errors.Is(err, windows.ERROR_CANCELLED) {
			t.Fatalf("expected UAC cancelled wrapped error, got %v", err)
		}
	})

	t.Run("shell execute error not uac cancelled", func(t *testing.T) {
		ops := elevatedWaitOps{
			shellExecuteEx: func(*shellExecuteInfoW) (bool, error) {
				return false, windows.ERROR_FILE_NOT_FOUND
			},
		}
		_, err := launchElevatedWaitWith(exe, time.Second, nil, ops)
		if err == nil || IsUACCancelled(err) || !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("zero process handle fails", func(t *testing.T) {
		waited := false
		ops := elevatedWaitOps{
			shellExecuteEx: func(*shellExecuteInfoW) (bool, error) { return true, nil },
			waitSingle: func(windows.Handle, uint32) (uint32, error) {
				waited = true
				return windows.WAIT_OBJECT_0, nil
			},
		}
		_, err := launchElevatedWaitWith(exe, time.Second, nil, ops)
		if err == nil || waited {
			t.Fatalf("expected error without waiting on nil handle: err=%v waited=%v", err, waited)
		}
	})

	t.Run("wait timeout closes handle", func(t *testing.T) {
		closed := false
		ops := elevatedWaitOps{
			shellExecuteEx: func(sei *shellExecuteInfoW) (bool, error) {
				sei.hProcess = fakeHandle
				return true, nil
			},
			waitSingle: func(windows.Handle, uint32) (uint32, error) {
				return uint32(windows.WAIT_TIMEOUT), nil
			},
			closeHandle: func(windows.Handle) error {
				closed = true
				return nil
			},
		}
		_, err := launchElevatedWaitWith(exe, 2*time.Second, nil, ops)
		if err == nil || !strings.Contains(err.Error(), "timed out") || !closed {
			t.Fatalf("expected timeout error and closed handle: err=%v closed=%v", err, closed)
		}
	})

	t.Run("wait error and exit code error close handle", func(t *testing.T) {
		closed := 0
		opsWaitErr := elevatedWaitOps{
			shellExecuteEx: func(sei *shellExecuteInfoW) (bool, error) {
				sei.hProcess = fakeHandle
				return true, nil
			},
			waitSingle: func(windows.Handle, uint32) (uint32, error) {
				return windows.WAIT_FAILED, windows.ERROR_INVALID_HANDLE
			},
			closeHandle: func(windows.Handle) error {
				closed++
				return nil
			},
		}
		if _, err := launchElevatedWaitWith(exe, time.Second, nil, opsWaitErr); !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
			t.Fatalf("expected wrapped wait error, got %v", err)
		}

		opsExitErr := elevatedWaitOps{
			shellExecuteEx: func(sei *shellExecuteInfoW) (bool, error) {
				sei.hProcess = fakeHandle
				return true, nil
			},
			waitSingle: func(windows.Handle, uint32) (uint32, error) {
				return windows.WAIT_OBJECT_0, nil
			},
			getExitCode: func(windows.Handle, *uint32) error {
				return windows.ERROR_ACCESS_DENIED
			},
			closeHandle: func(windows.Handle) error {
				closed++
				return nil
			},
		}
		if _, err := launchElevatedWaitWith(exe, time.Second, nil, opsExitErr); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("expected wrapped exit code error, got %v", err)
		}
		if closed != 2 {
			t.Fatalf("expected handle closed twice, got %d", closed)
		}
	})

	t.Run("empty exe path rejected", func(t *testing.T) {
		called := false
		ops := elevatedWaitOps{
			shellExecuteEx: func(*shellExecuteInfoW) (bool, error) {
				called = true
				return true, nil
			},
		}
		if _, err := launchElevatedWaitWith("   ", time.Second, nil, ops); err == nil || called {
			t.Fatalf("expected empty exe rejection without calling ShellExecuteExW: err=%v called=%v", err, called)
		}
	})
}

func TestVerifySameInteractiveUserWrapper(t *testing.T) {
	if !IsProcessElevated() {
		if err := VerifySameInteractiveUser(); err != nil {
			t.Fatalf("VerifySameInteractiveUser when non-elevated = %v, want nil", err)
		}
	}
}

func TestSetAdminOnlyFileDACLRealHandleAccess(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "sample.exe")
	if err := os.WriteFile(filePath, []byte("MZtest"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	userSD, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + tu.User.Sid.String() + ")")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString: %v", err)
	}
	defer runtime.KeepAlive(userSD)
	userDACL, _, err := userSD.DACL()
	if err != nil || userDACL == nil {
		t.Fatalf("DACL: %v", err)
	}

	baseOps := defaultAdminDACLOps()
	var gotAccess uint32
	ops := baseOps
	ops.openHandle = func(path string, access uint32) (windows.Handle, error) {
		gotAccess = access
		return baseOps.openHandle(path, access)
	}
	// Substitute only the owner/DACL payload with the current user's SID so real Win32 SetSecurityInfo runs without admin rights.
	ops.setSecurityInfo = func(h windows.Handle, secInfo windows.SECURITY_INFORMATION, _ *windows.SID, _ *windows.ACL) error {
		return baseOps.setSecurityInfo(h, secInfo, tu.User.Sid, userDACL)
	}

	const wantRequired = windows.WRITE_DAC | windows.WRITE_OWNER | windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES
	for _, target := range []string{dir, filePath} {
		gotAccess = 0
		if err := setAdminOnlyFileDACLWith(target, true, ops); err != nil {
			t.Fatalf("setAdminOnlyFileDACLWith(real %q) failed: %v", target, err)
		}
		if gotAccess&wantRequired != wantRequired {
			t.Fatalf("openHandle(%q) access=0x%x, missing required mask 0x%x", target, gotAccess, wantRequired)
		}
	}
}

func TestReadRegularFileNoReparseOnRunningExe(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	raw, err := readRegularFileNoReparse(exe)
	if err != nil {
		t.Fatalf("readRegularFileNoReparse(self exe %q) failed: %v", exe, err)
	}
	if len(raw) < 2 || raw[0] != 'M' || raw[1] != 'Z' {
		t.Fatalf("expected PE/MZ bytes from running exe, got len=%d", len(raw))
	}
}
