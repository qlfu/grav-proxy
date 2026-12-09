package patcher

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type AntigravityLaunchTarget struct {
	ExePath    string
	WorkDir    string
	IsWrapper  bool
	FromCustom bool
}

func StripLaunchPathQuotes(raw string) string {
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

func IsDirectAntigravityBinary(exePath string) bool {
	base := strings.ToLower(strings.TrimSpace(filepath.Base(exePath)))
	switch base {
	case "antigravity.exe", "antigravity ide.exe", "agy.exe", "ag_launch.exe":
		return true
	}
	return false
}

func isRegularFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func isIgnoredLauncherCandidate(name string) bool {
	low := strings.ToLower(name)
	return strings.HasPrefix(low, "unins") ||
		strings.Contains(low, "uninstall") ||
		strings.Contains(low, ".old") ||
		strings.Contains(low, ".tmp")
}

func resolveLauncherInDir(dir string, preferIDE bool) (string, error) {
	candidates := []string{"AntigravityUnlock.exe"}
	if preferIDE {
		candidates = append(candidates, "Antigravity IDE.exe", "Antigravity.exe")
	} else {
		candidates = append(candidates, "Antigravity.exe", "Antigravity IDE.exe")
	}
	candidates = append(candidates, "ag_launch.exe")

	for _, name := range candidates {
		p := filepath.Join(dir, name)
		if isRegularFile(p) {
			return p, nil
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("не удалось прочитать каталог %s: %w", dir, err)
	}
	var exes, scripts []string
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if isIgnoredLauncherCandidate(name) {
			continue
		}
		ext := strings.ToLower(filepath.Ext(name))
		switch ext {
		case ".exe":
			exes = append(exes, filepath.Join(dir, name))
		case ".cmd", ".bat":
			scripts = append(scripts, filepath.Join(dir, name))
		}
	}
	if len(exes) == 1 {
		return exes[0], nil
	}
	if len(exes) > 1 {
		var preferred []string
		for _, p := range exes {
			low := strings.ToLower(filepath.Base(p))
			if strings.Contains(low, "unlock") || strings.Contains(low, "antigravity") {
				preferred = append(preferred, p)
			}
		}
		if len(preferred) == 1 {
			return preferred[0], nil
		}
		return "", fmt.Errorf("в каталоге %s найдено несколько .exe — укажите конкретный файл", dir)
	}
	if len(scripts) == 1 {
		return scripts[0], nil
	}
	return "", fmt.Errorf("в каталоге %s не найден исполняемый файл запуска Antigravity", dir)
}

func ResolveAntigravityLaunchTarget(configuredPath string, preferIDE bool, roots []string) (AntigravityLaunchTarget, error) {
	cleaned := StripLaunchPathQuotes(configuredPath)
	if cleaned == "" {
		if len(roots) == 0 {
			roots = FindAntigravityRoots()
		}
		var mainExe string
		if preferIDE {
			mainExe = FindAntigravityIDEExe(roots)
		} else {
			mainExe = FindMainAntigravityExe(roots)
		}
		if mainExe == "" {
			return AntigravityLaunchTarget{}, fmt.Errorf("Antigravity не найден")
		}
		return AntigravityLaunchTarget{
			ExePath:    mainExe,
			WorkDir:    filepath.Dir(mainExe),
			IsWrapper:  false,
			FromCustom: false,
		}, nil
	}

	st, err := os.Stat(cleaned)
	if err != nil {
		return AntigravityLaunchTarget{}, fmt.Errorf("путь запуска Antigravity недоступен (%s): %w", cleaned, err)
	}
	exePath := cleaned
	workDir := filepath.Dir(cleaned)
	if st.IsDir() {
		resolved, err := resolveLauncherInDir(cleaned, preferIDE)
		if err != nil {
			return AntigravityLaunchTarget{}, err
		}
		exePath = resolved
		workDir = cleaned
	}
	return AntigravityLaunchTarget{
		ExePath:    exePath,
		WorkDir:    workDir,
		IsWrapper:  !IsDirectAntigravityBinary(exePath),
		FromCustom: true,
	}, nil
}
