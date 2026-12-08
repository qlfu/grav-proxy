package happ

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const BlookAutoURL = "blook://auto"

var maxBlookSyncFileBytes int64 = 16 * 1024 * 1024

func IsBlookAutoURL(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), BlookAutoURL)
}

type blookSyncFile struct {
	Keys []blookSyncKey `json:"keys"`
}

type blookSyncKey struct {
	ID                string `json:"id"`
	Zone              string `json:"zone"`
	Reserve           bool   `json:"reserve"`
	WhitelistPriority *int   `json:"whitelistPriority"`
	Original          []struct {
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
	} `json:"original"`
	Fragment struct {
		Outbounds []struct {
			Link string `json:"link"`
		} `json:"outbounds"`
	} `json:"fragment"`
}

var blookPreferredZones = map[string]int{
	"waw": 1,
	"tll": 2,
	"vno": 3,
	"rix": 4,
	"hel": 5,
	"cdg": 6,
	"ala": 7,
	"fra": 8,
	"ams": 9,
	"arn": 10,
	"lhr": 11,
	"jfk": 12,
	"zrh": 13,
	"sin": 14,
	"nrt": 15,
}

func isBlookBlockedRegion(zone, countryCode string) bool {
	z := strings.ToLower(strings.TrimSpace(zone))
	cc := strings.ToLower(strings.TrimSpace(countryCode))
	if strings.HasSuffix(z, "rr") || strings.HasSuffix(cc, "rr") {
		return true
	}
	for _, pfx := range []string{"ru", "by", "cn", "ir", "kp", "sy", "cu"} {
		if cc == pfx || cc == pfx+"wl" || cc == pfx+"rr" {
			return true
		}
	}
	for _, pfx := range []string{"svo", "msq", "led"} {
		if z == pfx || strings.HasPrefix(z, pfx) {
			return true
		}
	}
	return false
}

func isBlookWhitelistKey(k blookSyncKey, cc string) bool {
	if k.WhitelistPriority != nil {
		return true
	}
	z := strings.ToLower(strings.TrimSpace(k.Zone))
	if strings.HasSuffix(z, "wl") {
		return true
	}
	c := strings.ToLower(strings.TrimSpace(cc))
	if strings.HasSuffix(c, "wl") {
		return true
	}
	return false
}

func isBlookCustomXHTTP(ep Endpoint) bool {
	return strings.Contains(strings.ToLower(ep.XHTTPExtra), "blookxhttp")
}

func FindBlookSyncFile(extraRoots ...string) string {
	var candidates []string
	addRoot := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		candidates = append(candidates,
			filepath.Join(dir, "sync-keys.json"),
			filepath.Join(dir, "sync", "sync-keys.json"),
			filepath.Join(dir, "studio.oneonefive.blook.vpn", "sync", "sync-keys.json"),
		)
	}
	if len(extraRoots) > 0 {
		for _, er := range extraRoots {
			addRoot(er)
		}
	} else {
		for _, base := range appDataDirs() {
			addRoot(filepath.Join(base, "studio.oneonefive.blook.vpn"))
		}
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() > 0 {
			return p
		}
	}
	return ""
}

func ParseBlookSyncKeys(data []byte) ([]Endpoint, error) {
	var doc blookSyncFile
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse Blook sync-keys.json: %w", err)
	}

	type rankedNode struct {
		ep       Endpoint
		zoneRank int
		order    int
	}

	seen := make(map[string]struct{})
	var primary, secondary, reserve []rankedNode
	seq := 0

	for _, k := range doc.Keys {
		cc := ""
		if len(k.Original) > 0 {
			cc = strings.TrimSpace(k.Original[0].CountryCode)
		}
		if isBlookWhitelistKey(k, cc) || isBlookBlockedRegion(k.Zone, cc) {
			continue
		}
		zoneLow := strings.ToLower(strings.TrimSpace(k.Zone))
		zRank := 100
		if r, ok := blookPreferredZones[zoneLow]; ok {
			zRank = r
		}

		labelCC := strings.ToUpper(cc)
		if len(labelCC) > 2 {
			labelCC = labelCC[:2]
		}
		label := "Blook"
		if labelCC != "" && zoneLow != "" {
			label = fmt.Sprintf("Blook %s (%s)", labelCC, zoneLow)
		} else if zoneLow != "" {
			label = fmt.Sprintf("Blook (%s)", zoneLow)
		}

		var zoneEps []Endpoint
		for _, ob := range k.Fragment.Outbounds {
			ep, ok := ParseVlessURL(ob.Link)
			if !ok || !IsUsableNode(ep) || isBlookCustomXHTTP(ep) {
				continue
			}
			dedupKey := endpointDedupKey(ep)
			if _, dup := seen[dedupKey]; dup {
				continue
			}
			seen[dedupKey] = struct{}{}
			ep.Name = label
			zoneEps = append(zoneEps, ep)
		}
		if len(zoneEps) == 0 {
			continue
		}

		if k.Reserve {
			for _, ep := range zoneEps {
				seq++
				reserve = append(reserve, rankedNode{ep: ep, zoneRank: zRank, order: seq})
			}
			continue
		}

		primaryIdx := 0
		for i, ep := range zoneEps {
			if !strings.EqualFold(strings.TrimSpace(ep.ALPN), "h3") {
				primaryIdx = i
				break
			}
		}
		seq++
		primary = append(primary, rankedNode{ep: zoneEps[primaryIdx], zoneRank: zRank, order: seq})
		for i, ep := range zoneEps {
			if i == primaryIdx {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(ep.ALPN), "h3") {
				ep.Name = ep.Name + " [h3]"
			} else if ep.Server != zoneEps[primaryIdx].Server {
				ep.Name = ep.Name + " [pool]"
			}
			seq++
			secondary = append(secondary, rankedNode{ep: ep, zoneRank: zRank, order: seq})
		}
	}

	sortBucket := func(list []rankedNode) {
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].zoneRank != list[j].zoneRank {
				return list[i].zoneRank < list[j].zoneRank
			}
			return list[i].order < list[j].order
		})
	}
	sortBucket(primary)
	sortBucket(secondary)
	sortBucket(reserve)

	out := make([]Endpoint, 0, len(primary)+len(secondary)+len(reserve))
	for _, b := range [][]rankedNode{primary, secondary, reserve} {
		for _, rn := range b {
			out = append(out, rn.ep)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("в Blook VPN (sync-keys.json) не найдено подходящих зарубежных VLESS-узлов")
	}
	return out, nil
}

func LoadBlookNodes(extraRoots ...string) ([]Endpoint, string, error) {
	p := FindBlookSyncFile(extraRoots...)
	if p == "" {
		return nil, "", fmt.Errorf("конфигурация Blook VPN (sync-keys.json) не найдена")
	}
	raw, err := readFileCapped(p, maxBlookSyncFileBytes)
	if err != nil {
		return nil, "", fmt.Errorf("не удалось прочитать Blook sync-keys.json: %w", err)
	}
	nodes, err := ParseBlookSyncKeys(raw)
	if err != nil {
		return nil, "", err
	}
	return nodes, "Blook VPN (sync-keys.json)", nil
}

func FindBlookConfig(extraRoots ...string) HappDiscovery {
	nodes, _, err := LoadBlookNodes(extraRoots...)
	if err != nil || len(nodes) == 0 {
		return HappDiscovery{}
	}
	return HappDiscovery{
		SubURL:         BlookAutoURL,
		SubURLs:        []string{BlookAutoURL},
		Source:         fmt.Sprintf("Blook VPN (%d узлов)", len(nodes)),
		BlookAvailable: true,
		BlookNodeCount: len(nodes),
	}
}
