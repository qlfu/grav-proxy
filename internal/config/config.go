package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	saveMu  sync.Mutex
	saveSeq atomic.Uint64
)

const (
	AppVersion             = "2.4.0"
	GitHubRepo             = "qlfu/grav-proxy"
	DefaultProxyPt         = 28080
	DefaultPACPt           = 28081
	DefaultOpenCodeProxyPt = 28082
	DirName                = "GravProxy"
	ConfigFileName         = "config.json"
	TokenFileName          = "control.token"
)

type Components struct {
	Tray          bool `json:"tray"`
	Antigravity   bool `json:"antigravity"`
	BrowserPAC    bool `json:"browserPac"`
	YouTubePAC    bool `json:"youtubePac"`
	VPNTun        bool `json:"vpnTun"`
	OpenCode      bool `json:"openCode"`
	ClaudeDesktop bool `json:"claudeDesktop"`
}

type Config struct {
	Mode             string     `json:"mode"` // "vless" | "smartdns" | "upstream"
	EndpointURL      string     `json:"endpointUrl"`
	PinnedNode       bool       `json:"pinnedNode,omitempty"`
	SubscriptionURL  string     `json:"subscriptionUrl"`
	SmartDNSURL      string     `json:"smartDnsUrl"`
	ProxyPort              int        `json:"proxyPort"`
	PACPort                int        `json:"pacPort"`
	OpenCodeProxyPort      int        `json:"openCodeProxyPort,omitempty"`
	OpenCodeEndpointURL    string     `json:"openCodeEndpointUrl,omitempty"`
	OpenCodePinnedNode     bool       `json:"openCodePinnedNode,omitempty"`
	PACMode          string     `json:"pacMode,omitempty"` // "browser" | "system"
	VPNMode          string     `json:"vpnMode,omitempty"` // "ru-blocked" | "global"
	Theme                 string     `json:"theme"`             // "auto" | "dark" | "light"
	Components            Components `json:"components"`
	AntigravityLaunchPath string     `json:"antigravityLaunchPath,omitempty"`
	AntigravityAutoConfirm bool      `json:"antigravityAutoConfirm"`
	ClaudeBaseURL         string     `json:"claudeBaseUrl,omitempty"`
	ClaudeAuthScheme      string     `json:"claudeAuthScheme,omitempty"` // "bearer" | "x-api-key"
}

func Default() Config {
	return Config{
		Mode:        "vless",
		SmartDNSURL: "smartdns://auto",
		ProxyPort:         DefaultProxyPt,
		PACPort:           DefaultPACPt,
		OpenCodeProxyPort: DefaultOpenCodeProxyPt,
		PACMode:           "browser",
		VPNMode:     "ru-blocked",
		Theme:       "auto",
		Components: Components{
			Tray:          true,
			Antigravity:   true,
			BrowserPAC:    true,
			VPNTun:        false,
			OpenCode:      true,
			ClaudeDesktop: false,
		},
		AntigravityAutoConfirm: true,
		ClaudeAuthScheme:       "bearer",
	}
}

func NormalizeAntigravityLaunchPath(raw string) string {
	s := strings.TrimSpace(raw)
	for len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			s = strings.TrimSpace(s[1 : len(s)-1])
			continue
		}
		break
	}
	if s == "" {
		return ""
	}
	return filepath.Clean(s)
}

func DefaultDataDir() (string, error) {
	base := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", errors.New("LOCALAPPDATA is not set")
		}
		base = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(base, DirName), nil
}

func Load() (Config, string, error) {
	dir, err := DefaultDataDir()
	if err != nil {
		return Default(), "", err
	}
	cfg, err := LoadFromDir(dir)
	return cfg, dir, err
}

func LoadFromDir(dir string) (Config, error) {
	cfg := Default()
	path := filepath.Join(dir, ConfigFileName)
	data, err := readFileWithRetry(path)
	if err != nil {
		if os.IsNotExist(err) {
			cfg.applyLegacyEnvMigration()
			return cfg, nil
		}
		return cfg, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		cfg.applyLegacyEnvMigration()
		return cfg, nil
	}
	cfg.PACMode = ""
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Default(), err
	}
	if strings.TrimSpace(cfg.PACMode) == "" {
		cfg.PACMode = "system"
	}
	cfg.normalize()
	return cfg, nil
}

func (c *Config) Normalize() {
	c.normalize()
}

func (c *Config) normalize() {
	switch strings.ToLower(strings.TrimSpace(c.Mode)) {
	case "smartdns", "upstream", "vless":
		c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	default:
		c.Mode = "vless"
	}
	if strings.TrimSpace(c.SmartDNSURL) == "" {
		c.SmartDNSURL = "smartdns://auto"
	}
	if c.ProxyPort <= 0 || c.ProxyPort > 65535 {
		c.ProxyPort = DefaultProxyPt
	}
	if c.PACPort <= 0 || c.PACPort > 65535 {
		c.PACPort = DefaultPACPt
	}
	if c.PACPort == c.ProxyPort {
		if c.ProxyPort < 65535 {
			c.PACPort = c.ProxyPort + 1
		} else {
			c.PACPort = c.ProxyPort - 1
		}
	}
	if c.OpenCodeProxyPort <= 0 || c.OpenCodeProxyPort > 65535 {
		c.OpenCodeProxyPort = DefaultOpenCodeProxyPt
	}
	if c.OpenCodeProxyPort == c.ProxyPort || c.OpenCodeProxyPort == c.PACPort {
		picked := false
		for cand := c.OpenCodeProxyPort + 1; cand <= 65535; cand++ {
			if cand != c.ProxyPort && cand != c.PACPort {
				c.OpenCodeProxyPort = cand
				picked = true
				break
			}
		}
		if !picked {
			for cand := c.OpenCodeProxyPort - 1; cand >= 1; cand-- {
				if cand != c.ProxyPort && cand != c.PACPort {
					c.OpenCodeProxyPort = cand
					break
				}
			}
		}
	}
	c.OpenCodeEndpointURL = strings.TrimSpace(c.OpenCodeEndpointURL)
	if strings.EqualFold(strings.TrimSpace(c.PACMode), "system") {
		c.PACMode = "system"
	} else {
		c.PACMode = "browser"
	}
	if strings.EqualFold(strings.TrimSpace(c.VPNMode), "global") {
		c.VPNMode = "global"
	} else {
		c.VPNMode = "ru-blocked"
	}
	switch strings.ToLower(strings.TrimSpace(c.Theme)) {
	case "dark", "light", "auto":
		c.Theme = strings.ToLower(strings.TrimSpace(c.Theme))
	default:
		c.Theme = "auto"
	}
	if !strings.EqualFold(c.ClaudeAuthScheme, "x-api-key") {
		c.ClaudeAuthScheme = "bearer"
	} else {
		c.ClaudeAuthScheme = "x-api-key"
	}
	c.AntigravityLaunchPath = NormalizeAntigravityLaunchPath(c.AntigravityLaunchPath)
}

func (c *Config) applyLegacyEnvMigration() {
	ep, sub := ReadLegacyUserEnv()
	if sub != "" {
		c.SubscriptionURL = sub
	}
	if ep != "" {
		low := strings.ToLower(ep)
		switch {
		case strings.HasPrefix(low, "smartdns://"):
			c.Mode = "smartdns"
			c.SmartDNSURL = ep
		case strings.HasPrefix(low, "socks5://"), strings.HasPrefix(low, "socks://"), strings.HasPrefix(low, "http://"):
			c.Mode = "upstream"
			c.EndpointURL = ep
		default:
			c.Mode = "vless"
			c.EndpointURL = ep
		}
	}
	c.normalize()
}

func ReadLegacyUserEnv() (endpoint, subURL string) {
	k, err := registry.OpenKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		if v, _, err := k.GetStringValue("AG_PROXY_VLESS"); err == nil {
			endpoint = strings.TrimSpace(v)
		}
		if v, _, err := k.GetStringValue("AG_PROXY_SUB_URL"); err == nil {
			subURL = strings.TrimSpace(v)
		}
	}
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("AG_PROXY_VLESS"))
	}
	if subURL == "" {
		subURL = strings.TrimSpace(os.Getenv("AG_PROXY_SUB_URL"))
	}
	return endpoint, subURL
}

func SaveToDir(dir string, cfg Config) error {
	saveMu.Lock()
	defer saveMu.Unlock()

	cfg.normalize()
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, ConfigFileName)
	tmp := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), time.Now().UnixNano()+int64(saveSeq.Add(1)))
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmp)
		}
	}()
	if err := os.WriteFile(tmp, append(data, '\n'), 0644); err != nil {
		return err
	}
	if err := moveFileReplace(tmp, path); err != nil {
		return err
	}
	keepTmp = true
	return nil
}

func EnsureControlToken(dir string) (string, error) {
	saveMu.Lock()
	defer saveMu.Unlock()
	return ensureControlTokenUnlocked(dir)
}

func acquireTokenFileLock(lockPath string) (func(), error) {
	p16, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	delay := 5 * time.Millisecond
	for i := 0; i < 12; i++ {
		h, err = windows.CreateFile(
			p16,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil,
			windows.OPEN_ALWAYS,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if err == nil {
			break
		}
		var errno windows.Errno
		if errors.As(err, &errno) && (errno == windows.ERROR_SHARING_VIOLATION || errno == windows.ERROR_ACCESS_DENIED) {
			time.Sleep(delay)
			if delay < 50*time.Millisecond {
				delay *= 2
			}
			continue
		}
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	var ov windows.Overlapped
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return func() {
		var unlockOv windows.Overlapped
		_ = windows.UnlockFileEx(h, 0, 1, 0, &unlockOv)
		_ = windows.CloseHandle(h)
	}, nil
}

func ensureControlTokenUnlocked(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, TokenFileName)
	if tok, ok := readValidControlToken(path); ok {
		return tok, nil
	}

	unlock, err := acquireTokenFileLock(path + ".lock")
	if err != nil {
		return "", err
	}
	defer unlock()

	if tok, ok := readValidControlToken(path); ok {
		return tok, nil
	}

	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	tmp := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), time.Now().UnixNano()+int64(saveSeq.Add(1)))
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmp)
		}
	}()
	if err := os.WriteFile(tmp, []byte(tok), 0600); err != nil {
		return "", err
	}
	if err := moveFileReplace(tmp, path); err != nil {
		return "", err
	}
	keepTmp = true
	return tok, nil
}

func ReadControlToken(dir string) string {
	tok, ok := readValidControlToken(filepath.Join(dir, TokenFileName))
	if !ok {
		return ""
	}
	return tok
}

func readFileWithRetry(path string) ([]byte, error) {
	var data []byte
	var err error
	delay := 5 * time.Millisecond
	for i := 0; i < 12; i++ {
		data, err = os.ReadFile(path)
		if err == nil {
			return data, nil
		}
		var errno windows.Errno
		if errors.As(err, &errno) && (errno == windows.ERROR_SHARING_VIOLATION || errno == windows.ERROR_ACCESS_DENIED || errno == windows.ERROR_LOCK_VIOLATION) {
			time.Sleep(delay)
			if delay < 50*time.Millisecond {
				delay *= 2
			}
			continue
		}
		break
	}
	return nil, err
}

func isValidControlToken(tok string) bool {
	if len(tok) < 32 || len(tok) > 128 || len(tok)%2 != 0 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func readValidControlToken(path string) (string, bool) {
	raw, err := readFileWithRetry(path)
	if err != nil {
		return "", false
	}
	tok := strings.TrimSpace(string(raw))
	if !isValidControlToken(tok) {
		return "", false
	}
	return tok, true
}

func moveFileReplace(tmp, dst string) error {
	tmpPtr, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	flags := uint32(windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH)
	var mvErr error
	delay := 5 * time.Millisecond
	for i := 0; i < 12; i++ {
		mvErr = windows.MoveFileEx(tmpPtr, dstPtr, flags)
		if mvErr == nil {
			return nil
		}
		var errno windows.Errno
		if errors.As(mvErr, &errno) && (errno == windows.ERROR_SHARING_VIOLATION || errno == windows.ERROR_ACCESS_DENIED || errno == windows.ERROR_LOCK_VIOLATION) {
			time.Sleep(delay)
			if delay < 50*time.Millisecond {
				delay *= 2
			}
			continue
		}
		break
	}
	return mvErr
}
