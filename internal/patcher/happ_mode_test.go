package patcher

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

type memRegValue struct {
	rawName string
	strVal  string
	intVal  uint64
	valType uint32
}

type memRegNode struct {
	values map[string]memRegValue
}

type memRegStore struct {
	mu           sync.Mutex
	nodes        map[string]*memRegNode
	openKeyErr   func(root registry.Key, path string, access uint32) error
	createKeyErr func(root registry.Key, path string, access uint32) error
	setStringErr func(path, name string) error
}

func newMemRegStore() *memRegStore {
	return &memRegStore{
		nodes: make(map[string]*memRegNode),
	}
}

func memRegNormPath(root registry.Key, path string) string {
	return strings.ToLower(strings.Trim(strings.ReplaceAll(path, "/", `\`), `\`)) + "|" + rootTag(root)
}

func rootTag(root registry.Key) string {
	switch root {
	case registry.CURRENT_USER:
		return "hkcu"
	case registry.LOCAL_MACHINE:
		return "hklm"
	default:
		return "other"
	}
}

func (m *memRegStore) ensureParentsLocked(root registry.Key, norm string) {
	parts := strings.SplitN(norm, "|", 2)
	segs := strings.Split(parts[0], `\`)
	for i := 1; i <= len(segs); i++ {
		p := strings.Join(segs[:i], `\`) + "|" + parts[1]
		if _, ok := m.nodes[p]; !ok {
			m.nodes[p] = &memRegNode{values: make(map[string]memRegValue)}
		}
	}
}

func (m *memRegStore) OpenKey(root registry.Key, path string, access uint32) (regKey, error) {
	if m.openKeyErr != nil {
		if err := m.openKeyErr(root, path, access); err != nil {
			return nil, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	norm := memRegNormPath(root, path)
	if _, ok := m.nodes[norm]; !ok {
		return nil, registry.ErrNotExist
	}
	return &memRegKey{store: m, root: root, path: path, norm: norm}, nil
}

func (m *memRegStore) CreateKey(root registry.Key, path string, access uint32) (regKey, bool, error) {
	if m.createKeyErr != nil {
		if err := m.createKeyErr(root, path, access); err != nil {
			return nil, false, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	norm := memRegNormPath(root, path)
	_, existed := m.nodes[norm]
	m.ensureParentsLocked(root, norm)
	return &memRegKey{store: m, root: root, path: path, norm: norm}, existed, nil
}

func (m *memRegStore) DeleteKey(root registry.Key, path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	norm := memRegNormPath(root, path)
	if _, ok := m.nodes[norm]; !ok {
		return registry.ErrNotExist
	}
	parts := strings.SplitN(norm, "|", 2)
	prefix := parts[0] + `\`
	suffix := "|" + parts[1]
	for k := range m.nodes {
		if k != norm && strings.HasSuffix(k, suffix) && strings.HasPrefix(k, prefix) {
			return errors.New("key has subkeys")
		}
	}
	delete(m.nodes, norm)
	return nil
}

type memRegKey struct {
	store *memRegStore
	root  registry.Key
	path  string
	norm  string
}

func (k *memRegKey) GetStringValue(name string) (string, uint32, error) {
	k.store.mu.Lock()
	defer k.store.mu.Unlock()
	n, ok := k.store.nodes[k.norm]
	if !ok {
		return "", 0, registry.ErrNotExist
	}
	v, ok := n.values[strings.ToLower(name)]
	if !ok {
		return "", 0, registry.ErrNotExist
	}
	return v.strVal, v.valType, nil
}

func (k *memRegKey) GetIntegerValue(name string) (uint64, uint32, error) {
	k.store.mu.Lock()
	defer k.store.mu.Unlock()
	n, ok := k.store.nodes[k.norm]
	if !ok {
		return 0, 0, registry.ErrNotExist
	}
	v, ok := n.values[strings.ToLower(name)]
	if !ok {
		return 0, 0, registry.ErrNotExist
	}
	return v.intVal, v.valType, nil
}

func (k *memRegKey) SetStringValue(name, value string) error {
	if k.store.setStringErr != nil {
		if err := k.store.setStringErr(k.path, name); err != nil {
			return err
		}
	}
	k.store.mu.Lock()
	defer k.store.mu.Unlock()
	n, ok := k.store.nodes[k.norm]
	if !ok {
		return registry.ErrNotExist
	}
	n.values[strings.ToLower(name)] = memRegValue{rawName: name, strVal: value, valType: registry.SZ}
	return nil
}

func (k *memRegKey) SetExpandStringValue(name, value string) error {
	if k.store.setStringErr != nil {
		if err := k.store.setStringErr(k.path, name); err != nil {
			return err
		}
	}
	k.store.mu.Lock()
	defer k.store.mu.Unlock()
	n, ok := k.store.nodes[k.norm]
	if !ok {
		return registry.ErrNotExist
	}
	n.values[strings.ToLower(name)] = memRegValue{rawName: name, strVal: value, valType: registry.EXPAND_SZ}
	return nil
}

func (k *memRegKey) SetDWordValue(name string, value uint32) error {
	k.store.mu.Lock()
	defer k.store.mu.Unlock()
	n, ok := k.store.nodes[k.norm]
	if !ok {
		return registry.ErrNotExist
	}
	n.values[strings.ToLower(name)] = memRegValue{rawName: name, intVal: uint64(value), valType: registry.DWORD}
	return nil
}

func (k *memRegKey) DeleteValue(name string) error {
	k.store.mu.Lock()
	defer k.store.mu.Unlock()
	n, ok := k.store.nodes[k.norm]
	if !ok {
		return registry.ErrNotExist
	}
	ln := strings.ToLower(name)
	if _, exists := n.values[ln]; !exists {
		return registry.ErrNotExist
	}
	delete(n.values, ln)
	return nil
}

func (k *memRegKey) ReadValueNames(_ int) ([]string, error) {
	k.store.mu.Lock()
	defer k.store.mu.Unlock()
	n, ok := k.store.nodes[k.norm]
	if !ok {
		return nil, registry.ErrNotExist
	}
	out := make([]string, 0, len(n.values))
	for _, v := range n.values {
		out = append(out, v.rawName)
	}
	return out, nil
}

func (k *memRegKey) StatCounts() (uint32, uint32, error) {
	k.store.mu.Lock()
	defer k.store.mu.Unlock()
	n, ok := k.store.nodes[k.norm]
	if !ok {
		return 0, 0, registry.ErrNotExist
	}
	parts := strings.SplitN(k.norm, "|", 2)
	prefix := parts[0] + `\`
	suffix := "|" + parts[1]
	subKeys := make(map[string]struct{})
	for other := range k.store.nodes {
		if other != k.norm && strings.HasSuffix(other, suffix) && strings.HasPrefix(other, prefix) {
			rest := strings.TrimSuffix(other[len(prefix):], suffix)
			child := strings.SplitN(rest, `\`, 2)[0]
			subKeys[child] = struct{}{}
		}
	}
	return uint32(len(subKeys)), uint32(len(n.values)), nil
}

func (k *memRegKey) Close() error { return nil }

func TestHappTunOnlyLifecycle(t *testing.T) {
	const (
		prefsKey = `Software\TestHapp\Preferences`
		advKey   = `Software\TestHapp\Preferences\AdvancedSettings`
		inetKey  = `Software\TestHapp\InternetSettings`
	)
	noopWin := wininetProxyOps{
		query:  func() (uint32, string, bool) { return 0, "", false },
		apply:  func(uint32, bool, string) bool { return true },
		notify: func() {},
	}

	t.Run("fresh install unset systemProxy", func(t *testing.T) {
		reg := newMemRegStore()
		pk, _, err := reg.CreateKey(registry.CURRENT_USER, prefsKey, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		_ = pk.Close()
		ak, _, err := reg.CreateKey(registry.CURRENT_USER, advKey, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		_ = ak.Close()

		dataDir := t.TempDir()
		changed, _, err := configureHappTunOnlyAtKeyWithReg(prefsKey, advKey, dataDir, true, reg)
		if err != nil || !changed {
			t.Fatalf("expected changed=true err=nil, got changed=%v err=%v", changed, err)
		}

		rk, err := reg.OpenKey(registry.CURRENT_USER, advKey, registry.QUERY_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		gotSys, _, gErr := rk.GetStringValue("systemProxy")
		_ = rk.Close()
		if gErr != nil || gotSys != "false" {
			t.Fatalf("expected systemProxy=false, got %q (err=%v)", gotSys, gErr)
		}

		restored, err := restoreHappSettingsAtWithReg(advKey, inetKey, dataDir, false, reg, noopWin)
		if err != nil || !restored {
			t.Fatalf("expected restored=true err=nil, got restored=%v err=%v", restored, err)
		}
		rk2, err := reg.OpenKey(registry.CURRENT_USER, advKey, registry.QUERY_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		_, _, gErr2 := rk2.GetStringValue("systemProxy")
		_ = rk2.Close()
		if gErr2 == nil {
			t.Fatal("expected systemProxy value to be deleted on restore")
		}
		if _, err := os.Stat(filepath.Join(dataDir, happBackupFile)); !os.IsNotExist(err) {
			t.Fatal("expected happ-backup.json to be removed")
		}
	})

	t.Run("systemProxy true and tun false", func(t *testing.T) {
		reg := newMemRegStore()
		ak, _, err := reg.CreateKey(registry.CURRENT_USER, advKey, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		_ = ak.SetStringValue("systemProxy", "true")
		_ = ak.SetStringValue("tun", "false")
		_ = ak.Close()

		dataDir := t.TempDir()
		changed, _, err := configureHappTunOnlyAtKeyWithReg(prefsKey, advKey, dataDir, true, reg)
		if err != nil || !changed {
			t.Fatalf("expected changed=true err=nil, got changed=%v err=%v", changed, err)
		}

		rk, _ := reg.OpenKey(registry.CURRENT_USER, advKey, registry.QUERY_VALUE)
		gotSys, _, _ := rk.GetStringValue("systemProxy")
		gotTun, _, _ := rk.GetStringValue("tun")
		_ = rk.Close()
		if gotSys != "false" || gotTun != "true" {
			t.Fatalf("expected systemProxy=false tun=true, got %q %q", gotSys, gotTun)
		}

		restored, err := restoreHappSettingsAtWithReg(advKey, inetKey, dataDir, false, reg, noopWin)
		if err != nil || !restored {
			t.Fatalf("expected restored=true err=nil, got restored=%v err=%v", restored, err)
		}
		rk2, _ := reg.OpenKey(registry.CURRENT_USER, advKey, registry.QUERY_VALUE)
		restSys, _, _ := rk2.GetStringValue("systemProxy")
		restTun, _, _ := rk2.GetStringValue("tun")
		_ = rk2.Close()
		if restSys != "true" || restTun != "false" {
			t.Fatalf("expected restored systemProxy=true tun=false, got %q %q", restSys, restTun)
		}
	})

	t.Run("already systemProxy false", func(t *testing.T) {
		reg := newMemRegStore()
		ak, _, _ := reg.CreateKey(registry.CURRENT_USER, advKey, registry.SET_VALUE)
		_ = ak.SetStringValue("systemProxy", "false")
		_ = ak.Close()

		dataDir := t.TempDir()
		changed, _, err := configureHappTunOnlyAtKeyWithReg(prefsKey, advKey, dataDir, true, reg)
		if err != nil || changed {
			t.Fatalf("expected changed=false err=nil, got changed=%v err=%v", changed, err)
		}
		if _, err := os.Stat(filepath.Join(dataDir, happBackupFile)); !os.IsNotExist(err) {
			t.Fatal("expected no backup file when already in TUN-only mode")
		}
	})

	t.Run("tun unavailable noop", func(t *testing.T) {
		reg := newMemRegStore()
		ak, _, _ := reg.CreateKey(registry.CURRENT_USER, advKey, registry.SET_VALUE)
		_ = ak.SetStringValue("systemProxy", "true")
		_ = ak.Close()

		dataDir := t.TempDir()
		changed, _, err := configureHappTunOnlyAtKeyWithReg(prefsKey, advKey, dataDir, false, reg)
		if err != nil || changed {
			t.Fatalf("expected changed=false err=nil when TUN unavailable, got changed=%v err=%v", changed, err)
		}
		rk, _ := reg.OpenKey(registry.CURRENT_USER, advKey, registry.QUERY_VALUE)
		gotSys, _, _ := rk.GetStringValue("systemProxy")
		_ = rk.Close()
		if gotSys != "true" {
			t.Fatalf("expected systemProxy to remain true, got %q", gotSys)
		}
	})

	t.Run("already systemProxy false and tun false noop", func(t *testing.T) {
		reg := newMemRegStore()
		ak, _, err := reg.CreateKey(registry.CURRENT_USER, advKey, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		_ = ak.SetStringValue("systemProxy", "false")
		_ = ak.SetStringValue("tun", "false")
		_ = ak.Close()

		dataDir := t.TempDir()
		changed, _, err := configureHappTunOnlyAtKeyWithReg(prefsKey, advKey, dataDir, true, reg)
		if err != nil || changed {
			t.Fatalf("expected changed=false err=nil when systemProxy already false, got changed=%v err=%v", changed, err)
		}
		rk, _ := reg.OpenKey(registry.CURRENT_USER, advKey, registry.QUERY_VALUE)
		gotTun, _, _ := rk.GetStringValue("tun")
		_ = rk.Close()
		if gotTun != "false" {
			t.Fatalf("expected tun to remain false, got %q", gotTun)
		}
	})

	t.Run("restore cleans backup when happ uninstalled", func(t *testing.T) {
		reg := newMemRegStore()
		dataDir := t.TempDir()
		bakPath := filepath.Join(dataDir, happBackupFile)
		if err := os.WriteFile(bakPath, []byte(`{"hadSystemProxy":true,"systemProxy":"true"}`), 0644); err != nil {
			t.Fatal(err)
		}
		restored, err := restoreHappSettingsAtWithReg(`Software\MissingUninstalledHapp\AdvancedSettings`, inetKey, dataDir, false, reg, noopWin)
		if err != nil || restored {
			t.Fatalf("expected restored=false err=nil when Happ uninstalled, got restored=%v err=%v", restored, err)
		}
		if _, statErr := os.Stat(bakPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected happ-backup.json to be cleaned up when Happ is uninstalled, err=%v", statErr)
		}
	})
}

func TestIsLoopbackProxyServer(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:10809":                                                      true,
		"localhost:7890":                                                       true,
		"[::1]:10809":                                                          true,
		"http=127.0.0.1:10809;https=127.0.0.1:10809":                           true,
		"http=http://127.0.0.1:2080;https=127.0.0.1:2080;socks=127.0.0.1:2081": true,
		"http=127.0.0.1:10809;https=proxy.corp.local:3128":                     false,
		"10.0.0.1:8080":                                                        false,
		"":                                                                     false,
		"127.0.0.1":                                                            false,
	}
	for srv, want := range cases {
		if got := isLoopbackProxyServer(srv); got != want {
			t.Fatalf("isLoopbackProxyServer(%q) = %v, want %v", srv, got, want)
		}
	}
}

func TestClearAndRestoreLoopbackProxyBackup(t *testing.T) {
	reg := newMemRegStore()
	const (
		prefsKey = `Software\TestHappInet\Preferences`
		advKey   = `Software\TestHappInet\Preferences\AdvancedSettings`
		inetKey  = `Software\TestHappInet\InternetSettings`
	)
	noopWin := wininetProxyOps{
		query:  func() (uint32, string, bool) { return 0, "", false },
		apply:  func(uint32, bool, string) bool { return true },
		notify: func() {},
	}

	for _, sub := range []string{prefsKey, advKey, inetKey} {
		k, _, err := reg.CreateKey(registry.CURRENT_USER, sub, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		_ = k.Close()
	}

	ik, err := reg.OpenKey(registry.CURRENT_USER, inetKey, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	origSrv := "http=127.0.0.1:10809;https=127.0.0.1:10809"
	_ = ik.SetDWordValue("ProxyEnable", 1)
	_ = ik.SetStringValue("ProxyServer", origSrv)
	_ = ik.Close()

	dataDir := t.TempDir()
	changed, _, err := configureHappTunOnlyAtKeyWithReg(prefsKey, advKey, dataDir, true, reg)
	if err != nil || !changed {
		t.Fatalf("configureHappTunOnlyAtKeyWithReg failed: changed=%v err=%v", changed, err)
	}
	if cleared := clearStaleLoopbackProxyWithReg(inetKey, dataDir, false, noopWin, reg); !cleared {
		t.Fatal("expected clearStaleLoopbackProxyWithReg to clear protocol-prefixed loopback proxy")
	}

	rk, err := reg.OpenKey(registry.CURRENT_USER, inetKey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	enAfterClear, _, _ := rk.GetIntegerValue("ProxyEnable")
	_ = rk.Close()
	if enAfterClear != 0 {
		t.Fatalf("expected ProxyEnable=0 after clear, got %d", enAfterClear)
	}

	restored, err := restoreHappSettingsAtWithReg(advKey, inetKey, dataDir, false, reg, noopWin)
	if err != nil || !restored {
		t.Fatalf("restoreHappSettingsAtWithReg failed: restored=%v err=%v", restored, err)
	}
	rk2, err := reg.OpenKey(registry.CURRENT_USER, inetKey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	enRestored, _, _ := rk2.GetIntegerValue("ProxyEnable")
	srvRestored, _, _ := rk2.GetStringValue("ProxyServer")
	_ = rk2.Close()
	if enRestored != 1 || srvRestored != origSrv {
		t.Fatalf("expected restored ProxyEnable=1 ProxyServer=%q, got %d %q", origSrv, enRestored, srvRestored)
	}
}

func TestHappCorruptBackupPreservation(t *testing.T) {
	reg := newMemRegStore()
	dataDir := t.TempDir()
	bakPath := filepath.Join(dataDir, happBackupFile)
	corrupt := []byte(`{corrupt`)
	if err := os.WriteFile(bakPath, corrupt, 0644); err != nil {
		t.Fatal(err)
	}
	restored, err := restoreHappSettingsAtWithReg(`Software\GravProxyNonExistent`, `Software\Inet`, dataDir, false, reg, wininetProxyOps{})
	if err == nil || restored {
		t.Fatalf("expected error on corrupt happ backup, got restored=%v err=%v", restored, err)
	}
	after, rErr := os.ReadFile(bakPath)
	if rErr != nil || !bytes.Equal(after, corrupt) {
		t.Fatalf("corrupt happ-backup.json was removed or modified: err=%v content=%q", rErr, after)
	}
}

func TestWinINetProxyStructSizes(t *testing.T) {
	ptrSize := unsafe.Sizeof(uintptr(0))
	var wantOptSize, wantOptValOff, wantListSize, wantConnOff, wantCountOff, wantErrOff, wantOptsOff uintptr
	if ptrSize == 8 {
		wantOptSize, wantOptValOff = 16, 8
		wantListSize, wantConnOff, wantCountOff, wantErrOff, wantOptsOff = 32, 8, 16, 20, 24
	} else {
		wantOptSize, wantOptValOff = 12, 4
		wantListSize, wantConnOff, wantCountOff, wantErrOff, wantOptsOff = 20, 4, 8, 12, 16
	}
	if got := unsafe.Sizeof(wininetPerConnOption{}); got != wantOptSize {
		t.Fatalf("wininetPerConnOption size: got %d want %d", got, wantOptSize)
	}
	if got := unsafe.Offsetof(wininetPerConnOption{}.value); got != wantOptValOff {
		t.Fatalf("wininetPerConnOption.value offset: got %d want %d", got, wantOptValOff)
	}
	if got := unsafe.Sizeof(wininetPerConnOptionList{}); got != wantListSize {
		t.Fatalf("wininetPerConnOptionList size: got %d want %d", got, wantListSize)
	}
	if got := unsafe.Offsetof(wininetPerConnOptionList{}.pszConnection); got != wantConnOff {
		t.Fatalf("wininetPerConnOptionList.pszConnection offset: got %d want %d", got, wantConnOff)
	}
	if got := unsafe.Offsetof(wininetPerConnOptionList{}.dwOptionCount); got != wantCountOff {
		t.Fatalf("wininetPerConnOptionList.dwOptionCount offset: got %d want %d", got, wantCountOff)
	}
	if got := unsafe.Offsetof(wininetPerConnOptionList{}.dwOptionError); got != wantErrOff {
		t.Fatalf("wininetPerConnOptionList.dwOptionError offset: got %d want %d", got, wantErrOff)
	}
	if got := unsafe.Offsetof(wininetPerConnOptionList{}.pOptions); got != wantOptsOff {
		t.Fatalf("wininetPerConnOptionList.pOptions offset: got %d want %d", got, wantOptsOff)
	}
}

func TestWinINetQueryFailureDoesNotWipeFlags(t *testing.T) {
	reg := newMemRegStore()
	const inetKey = `Software\TestHappWinINet\InternetSettings`

	ik, _, err := reg.CreateKey(registry.CURRENT_USER, inetKey, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	_ = ik.SetDWordValue("ProxyEnable", 1)
	_ = ik.SetStringValue("ProxyServer", "127.0.0.1:10809")
	_ = ik.Close()

	applyCalls := 0
	notifyCalls := 0
	failOps := wininetProxyOps{
		query: func() (uint32, string, bool) { return 0, "", false },
		apply: func(flags uint32, setServer bool, proxyServer string) bool {
			applyCalls++
			return true
		},
		notify: func() { notifyCalls++ },
	}

	dataDir := t.TempDir()
	if !clearStaleLoopbackProxyWithReg(inetKey, dataDir, true, failOps, reg) {
		t.Fatal("expected clearStaleLoopbackProxyWithReg to clear registry loopback proxy even when WinINet query fails")
	}
	if applyCalls != 0 {
		t.Fatalf("applyWinINetProxyFlags must not be called when query fails, called %d times", applyCalls)
	}
	if notifyCalls != 1 {
		t.Fatalf("expected notifyWinINetChanged once when query fails, called %d times", notifyCalls)
	}

	bak, exists, err := loadHappModeBackup(filepath.Join(dataDir, happBackupFile))
	if err != nil || !exists || !bak.ClearedLoopbackProxy {
		t.Fatalf("expected saved loopback backup, got exists=%v err=%v bak=%+v", exists, err, bak)
	}
	if !restoreLoopbackProxyWithReg(inetKey, bak, true, failOps, reg) {
		t.Fatal("expected restoreLoopbackProxyWithReg to restore registry proxy when WinINet query fails")
	}
	if applyCalls != 0 {
		t.Fatalf("applyWinINetProxyFlags must not be called during restore when query fails, called %d times", applyCalls)
	}
	if notifyCalls != 2 {
		t.Fatalf("expected notifyWinINetChanged on restore when query fails, got %d", notifyCalls)
	}

	const autoFlags uint32 = wininetProxyTypeDirect | wininetProxyTypeProxy | 0x00000004 | 0x00000008
	var appliedFlags []uint32
	okOps := wininetProxyOps{
		query: func() (uint32, string, bool) { return autoFlags, "127.0.0.1:10809", true },
		apply: func(flags uint32, setServer bool, proxyServer string) bool {
			appliedFlags = append(appliedFlags, flags)
			return true
		},
		notify: func() {},
	}
	if !clearStaleLoopbackProxyWithReg(inetKey, t.TempDir(), true, okOps, reg) {
		t.Fatal("expected clearStaleLoopbackProxyWithReg to succeed with valid WinINet query")
	}
	if len(appliedFlags) != 1 || appliedFlags[0] != (autoFlags&^wininetProxyTypeProxy) {
		t.Fatalf("expected clear to preserve AUTO_PROXY_URL/AUTO_DETECT flags (0x%x), got %v", autoFlags&^wininetProxyTypeProxy, appliedFlags)
	}
}

func TestHappCorruptBackupRejectedOnConfigureAndSave(t *testing.T) {
	reg := newMemRegStore()
	const (
		prefsKey = `Software\TestHappCorrupt\Preferences`
		advKey   = `Software\TestHappCorrupt\Preferences\AdvancedSettings`
		inetKey  = `Software\TestHappCorrupt\InternetSettings`
	)

	for _, sub := range []string{prefsKey, advKey, inetKey} {
		k, _, err := reg.CreateKey(registry.CURRENT_USER, sub, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		_ = k.Close()
	}
	ak, _ := reg.OpenKey(registry.CURRENT_USER, advKey, registry.SET_VALUE)
	_ = ak.SetStringValue("systemProxy", "true")
	_ = ak.Close()
	ik, _ := reg.OpenKey(registry.CURRENT_USER, inetKey, registry.SET_VALUE)
	_ = ik.SetDWordValue("ProxyEnable", 1)
	_ = ik.SetStringValue("ProxyServer", "127.0.0.1:10809")
	_ = ik.Close()

	dataDir := t.TempDir()
	bakPath := filepath.Join(dataDir, happBackupFile)
	corrupt := []byte(`{"hadSystemProxy": broken`)
	if err := os.WriteFile(bakPath, corrupt, 0644); err != nil {
		t.Fatal(err)
	}

	if changed, _, err := configureHappTunOnlyAtKeyWithReg(prefsKey, advKey, dataDir, true, reg); err == nil || changed {
		t.Fatalf("expected error from configureHappTunOnlyAtKeyWithReg on corrupt backup, got changed=%v err=%v", changed, err)
	}
	if err := saveLoopbackProxyBackup(dataDir, 1, "127.0.0.1:10809", 3); err == nil {
		t.Fatal("expected error from saveLoopbackProxyBackup on corrupt backup")
	}
	if cleared := clearStaleLoopbackProxyWithReg(inetKey, dataDir, false, wininetProxyOps{}, reg); cleared {
		t.Fatal("expected clearStaleLoopbackProxyWithReg to abort when happ-backup.json is corrupt")
	}

	rk, _ := reg.OpenKey(registry.CURRENT_USER, advKey, registry.QUERY_VALUE)
	gotSys, _, _ := rk.GetStringValue("systemProxy")
	_ = rk.Close()
	if gotSys != "true" {
		t.Fatalf("systemProxy was mutated despite corrupt backup: got %q", gotSys)
	}
	irk, _ := reg.OpenKey(registry.CURRENT_USER, inetKey, registry.QUERY_VALUE)
	gotEn, _, _ := irk.GetIntegerValue("ProxyEnable")
	_ = irk.Close()
	if gotEn != 1 {
		t.Fatalf("ProxyEnable was mutated despite corrupt backup: got %d", gotEn)
	}
	after, err := os.ReadFile(bakPath)
	if err != nil || !bytes.Equal(after, corrupt) {
		t.Fatalf("corrupt happ-backup.json was modified: err=%v content=%q", err, after)
	}
}

func TestTrustedHappExePathAndDeElevatedRelaunch(t *testing.T) {
	roots := []string{
		`C:\Program Files`,
		`C:\Program Files (x86)`,
		`C:\Users\Alice\AppData\Local\Programs`,
		`C:\Users\Alice\AppData\Local\Happ`,
		`C:\Users\Alice\AppData\Local\FlyFrogLLC`,
		`C:\Users\Alice\AppData\Roaming\Happ`,
	}
	noReparse := func(string) bool { return false }

	trustedCases := []string{
		`C:\Program Files\FlyFrogLLC\Happ\happ.exe`,
		`C:\Program Files (x86)\Happ\Happ.exe`,
		`C:\Users\Alice\AppData\Local\Programs\Happ\happ.exe`,
		`C:\Users\Alice\AppData\Local\Happ\happ.exe`,
		`C:\Users\Alice\AppData\Roaming\Happ\happ.exe`,
	}
	for _, p := range trustedCases {
		if !isTrustedHappExePathWith(p, roots, noReparse) {
			t.Fatalf("expected trusted Happ path %q to pass", p)
		}
	}

	untrustedCases := []string{
		"",
		`C:\Users\Alice\AppData\Local\Temp\happ.exe`,
		`C:\Users\Alice\Downloads\happ.exe`,
		`C:\Users\Alice\AppData\Local\HappEvil\happ.exe`,
		`\\evil-server\share\happ.exe`,
		`C:\Program Files\FlyFrogLLC\Happ\evil.exe`,
		`relative\happ.exe`,
	}
	for _, p := range untrustedCases {
		if isTrustedHappExePathWith(p, roots, noReparse) {
			t.Fatalf("expected untrusted Happ path %q to be rejected", p)
		}
	}

	reparseFile := `C:\Program Files\FlyFrogLLC\Happ\happ.exe`
	if isTrustedHappExePathWith(reparseFile, roots, func(p string) bool {
		return strings.EqualFold(p, reparseFile)
	}) {
		t.Fatal("expected reparse point happ.exe to be rejected")
	}
	if isTrustedHappExePathWith(reparseFile, roots, func(p string) bool {
		return strings.EqualFold(p, `C:\Program Files\FlyFrogLLC\Happ`)
	}) {
		t.Fatal("expected happ.exe inside reparse point directory to be rejected")
	}

	// findRunningHappExeWith skips untrusted %TEMP%\happ.exe and picks trusted install.
	exePath, pids := findRunningHappExeWith(
		func(fn func(pid, parentPID uint32, exeLower string) bool) bool {
			fn(101, 1, "happ.exe")
			fn(202, 1, "happ.exe")
			return true
		},
		func(pid uint32) string {
			if pid == 101 {
				return `C:\Users\Alice\AppData\Local\Temp\happ.exe`
			}
			return `C:\Program Files\FlyFrogLLC\Happ\happ.exe`
		},
		func(p string) bool { return isTrustedHappExePathWith(p, roots, noReparse) },
	)
	if exePath != `C:\Program Files\FlyFrogLLC\Happ\happ.exe` || len(pids) != 1 || pids[0] != 202 {
		t.Fatalf("unexpected findRunningHappExeWith result: exe=%q pids=%v", exePath, pids)
	}

	// Elevated relaunch uses de-elevation and refuses to fall back to direct exec on error.
	directCalled := false
	deElevCalled := false
	simErr := errors.New("explorer token unavailable")
	err := relaunchHappGUIWith(
		`C:\Program Files\FlyFrogLLC\Happ\happ.exe`,
		true,
		func(p string) bool { return isTrustedHappExePathWith(p, roots, noReparse) },
		func(hide bool, exe string, args ...string) error {
			deElevCalled = true
			if hide {
				t.Error("expected hideWindow=false for Happ GUI")
			}
			return simErr
		},
		func(string, ...string) error {
			directCalled = true
			return nil
		},
	)
	if !deElevCalled || directCalled || !errors.Is(err, simErr) {
		t.Fatalf("elevated relaunch must not fall back to direct exec: deElev=%v direct=%v err=%v", deElevCalled, directCalled, err)
	}

	// Untrusted path refused even when non-elevated.
	if err := relaunchHappGUIWith(
		`C:\Users\Alice\AppData\Local\Temp\happ.exe`,
		false,
		func(p string) bool { return isTrustedHappExePathWith(p, roots, noReparse) },
		func(bool, string, ...string) error { return nil },
		func(string, ...string) error {
			directCalled = true
			return nil
		},
	); err == nil || directCalled {
		t.Fatalf("expected untrusted Happ path to be refused before launch: direct=%v err=%v", directCalled, err)
	}
}

func TestQueryWinINetProxySettingsFlagsUIAndGlobalFreeOnError(t *testing.T) {
	var queried []uint32
	flags, srv, ok := queryWinINetProxySettingsWith(func(opt uint32) (uint32, string, bool) {
		queried = append(queried, opt)
		return wininetProxyTypeDirect | 0x00000008, "127.0.0.1:10809", true
	})
	if !ok || len(queried) != 1 || queried[0] != wininetPerConnFlagsUI || srv != "127.0.0.1:10809" || flags&0x00000008 == 0 {
		t.Fatalf("expected FLAGS_UI (10) first: ok=%v queried=%v flags=0x%x srv=%q", ok, queried, flags, srv)
	}

	queried = nil
	flags, srv, ok = queryWinINetProxySettingsWith(func(opt uint32) (uint32, string, bool) {
		queried = append(queried, opt)
		if opt == wininetPerConnFlagsUI {
			return 0, "", false
		}
		return wininetProxyTypeDirect | wininetProxyTypeProxy, "127.0.0.1:10809", true
	})
	if !ok || len(queried) != 2 || queried[0] != wininetPerConnFlagsUI || queried[1] != wininetPerConnFlags || srv != "127.0.0.1:10809" || flags == 0 {
		t.Fatalf("expected fallback order [10, 1]: ok=%v queried=%v flags=0x%x srv=%q", ok, queried, flags, srv)
	}

	var freed uintptr
	const fakeAlloc uintptr = 0x12345678
	_, _, okErr := queryWinINetProxySettingsOptionWith(
		wininetPerConnFlagsUI,
		func(_ *wininetPerConnOptionList, opts *[2]wininetPerConnOption, _ *uint32) uintptr {
			opts[1].value = uint64(fakeAlloc)
			return 0
		},
		func(ptr uintptr) {
			freed = ptr
		},
	)
	if okErr {
		t.Fatal("expected ok=false when InternetQueryOptionW returns 0")
	}
	if freed != fakeAlloc {
		t.Fatalf("expected GlobalFree(%#x) on failed query, got %#x", fakeAlloc, freed)
	}
}

func TestConfigureHappTunOnlyRelaunchesWhenUnchanged(t *testing.T) {
	relaunched := ""
	clearedProxy := false
	changed, msg, err := configureHappTunOnlyFlow(
		t.TempDir(),
		func() (string, []uint32) { return `C:\Program Files\FlyFrogLLC\Happ\happ.exe`, []uint32{4242} },
		func([]uint32) bool { return true },
		func(string) (bool, string, error) { return false, "Happ уже в режиме TUN (System Proxy отключён)", nil },
		func(string) { clearedProxy = true },
		func(exe string) error {
			relaunched = exe
			return nil
		},
	)
	if err != nil || changed {
		t.Fatalf("unexpected result: changed=%v err=%v", changed, err)
	}
	if clearedProxy {
		t.Fatal("clearStaleLoopbackProxy must not run when changed==false")
	}
	if relaunched != `C:\Program Files\FlyFrogLLC\Happ\happ.exe` {
		t.Fatalf("expected Happ to be relaunched even when changed==false, got %q", relaunched)
	}
	if !strings.Contains(msg, "Happ перезапущен") {
		t.Fatalf("expected relaunch note in msg, got %q", msg)
	}
}
