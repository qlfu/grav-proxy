package happ

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseVlessXHTTPFields(t *testing.T) {
	raw := `vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&security=tls&sni=cdn.example.com&fp=edge&alpn=h2%2Chttp%2F1.1&mode=stream-one&path=%2Fx&host=edge.example.com&extra=%7B%22noGRPCHeader%22%3Atrue%7D#DE`
	ep, ok := ParseVlessURL(raw)
	if !ok {
		t.Fatal("expected valid XHTTP VLESS URL")
	}
	if ep.Transport != "xhttp" || ep.Security != "tls" || ep.XHTTPMode != "stream-one" {
		t.Fatalf("unexpected transport/security/mode: %+v", ep)
	}
	if ep.Path != "/x" || ep.Host != "edge.example.com" || ep.ALPN != "h2,http/1.1" || ep.FP != "edge" {
		t.Fatalf("unexpected xhttp params: %+v", ep)
	}
	if ep.XHTTPExtra != `{"noGRPCHeader":true}` {
		t.Fatalf("unexpected extra: %q", ep.XHTTPExtra)
	}
}

func TestParseBlookSyncKeysFilteringAndOrdering(t *testing.T) {
	sample := `{
		"keys": [
			{
				"id": "1",
				"zone": "svo",
				"reserve": false,
				"original": [{"country": "Russia", "countryCode": "ru"}],
				"fragment": {"outbounds": [{"link": "vless://11111111-2222-3333-4444-555555555555@ru.example.com:443?type=xhttp&security=tls&mode=stream-one"}]}
			},
			{
				"id": "2",
				"zone": "msq",
				"reserve": false,
				"original": [{"country": "Belarus", "countryCode": "by"}],
				"fragment": {"outbounds": [{"link": "vless://11111111-2222-3333-4444-555555555555@by.example.com:443?type=xhttp&security=tls&mode=stream-one"}]}
			},
			{
				"id": "3",
				"zone": "amswl",
				"reserve": false,
				"whitelistPriority": -1,
				"original": [{"country": "NL WL", "countryCode": "nlwl"}],
				"fragment": {"outbounds": [
					{"link": "vless://11111111-2222-3333-4444-555555555555@wl1.example.com:443?type=xhttp&security=tls&mode=packet-up&extra=%7B%22blookXhttpUpload%22%3Atrue%7D"},
					{"link": "vless://11111111-2222-3333-4444-555555555555@wl2.example.com:443?type=xhttp&security=tls&mode=packet-up&extra=%7B%22noGRPCHeader%22%3Atrue%7D"}
				]}
			},
			{
				"id": "3b",
				"zone": "hel2",
				"reserve": false,
				"whitelistPriority": 0,
				"original": [{"country": "Finland", "countryCode": "fi"}],
				"fragment": {"outbounds": [
					{"link": "vless://11111111-2222-3333-4444-555555555555@wl-prio.example.com:443?type=xhttp&security=tls&mode=stream-one"}
				]}
			},
			{
				"id": "3c",
				"zone": "wawrr",
				"reserve": true,
				"original": [{"country": "Poland", "countryCode": "plrr"}],
				"fragment": {"outbounds": [
					{"link": "vless://11111111-2222-3333-4444-555555555555@plrr-res.example.com:443?type=xhttp&security=tls&mode=stream-one"}
				]}
			},
			{
				"id": "3d",
				"zone": "arnrr",
				"reserve": true,
				"original": [{"country": "Sweden", "countryCode": "serr"}],
				"fragment": {"outbounds": [
					{"link": "vless://11111111-2222-3333-4444-555555555555@serr-res.example.com:443?type=xhttp&security=tls&mode=stream-one"}
				]}
			},
			{
				"id": "3e",
				"zone": "waw",
				"reserve": true,
				"original": [{"country": "Poland", "countryCode": "pl"}],
				"fragment": {"outbounds": [
					{"link": "vless://11111111-2222-3333-4444-555555555555@pl-res.example.com:443?type=xhttp&security=tls&mode=stream-one"}
				]}
			},
			{
				"id": "4",
				"zone": "jfk",
				"reserve": false,
				"original": [{"country": "US", "countryCode": "us"}],
				"fragment": {"outbounds": [
					{"link": "vless://11111111-2222-3333-4444-555555555555@us-h3.example.com:443?type=xhttp&security=tls&alpn=h3&mode=stream-one"},
					{"link": "vless://11111111-2222-3333-4444-555555555555@us-h2.example.com:443?type=xhttp&security=tls&alpn=h2%2Chttp%2F1.1&mode=stream-one"}
				]}
			},
			{
				"id": "5",
				"zone": "fra",
				"reserve": false,
				"original": [{"country": "Germany", "countryCode": "de"}],
				"fragment": {"outbounds": [
					{"link": "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&security=tls&alpn=h2%2Chttp%2F1.1&mode=stream-one"}
				]}
			}
		]
	}`

	nodes, err := ParseBlookSyncKeys([]byte(sample))
	if err != nil {
		t.Fatalf("ParseBlookSyncKeys failed: %v", err)
	}
	if len(nodes) != 4 {
		t.Fatalf("expected 4 usable non-RU non-whitelist nodes, got %d: %+v", len(nodes), nodes)
	}
	if nodes[0].Server != "de.example.com" || nodes[0].Name != "Blook DE (fra)" {
		t.Fatalf("expected fra first, got %+v", nodes[0])
	}
	if nodes[1].Server != "us-h2.example.com" {
		t.Fatalf("expected jfk h2 primary second, got %+v", nodes[1])
	}
	if nodes[2].Server != "us-h3.example.com" {
		t.Fatalf("expected jfk h3 secondary third, got %+v", nodes[2])
	}
	if nodes[3].Server != "pl-res.example.com" {
		t.Fatalf("expected reserve node last and all whitelist nodes excluded, got %+v", nodes[3])
	}
}

func TestWhitelistNodesExcludedInIsUsableNode(t *testing.T) {
	blockedNames := []string{
		"Швеция — Белый список #8",
		"Белые списки | Финляндия",
		"Нидерланды [Whitelist]",
		"NL WL #8",
		"Финляндия (БС) #4",
		"Обход БС Германия",
	}
	for _, name := range blockedNames {
		ep := Endpoint{Kind: KindVLESS, Server: "de.example.com", Port: 443, Name: name}
		if IsUsableNode(ep) {
			t.Fatalf("expected whitelist node %q to be excluded", name)
		}
	}

	allowedNames := []string{
		"Germany Frankfurt #1",
		"Нидерланды Амстердам #2",
		"Newland Cloud #3",
		"OwlFast EU",
	}
	for _, name := range allowedNames {
		ep := Endpoint{Kind: KindVLESS, Server: "de.example.com", Port: 443, Name: name}
		if !IsUsableNode(ep) {
			t.Fatalf("expected normal node %q to stay usable", name)
		}
	}
}

func TestFindBlookConfigInExtraRoot(t *testing.T) {
	tmp := t.TempDir()
	syncDir := filepath.Join(tmp, "sync")
	if err := os.MkdirAll(syncDir, 0755); err != nil {
		t.Fatal(err)
	}
	payload := `{"keys":[{"zone":"fra","original":[{"countryCode":"de"}],"fragment":{"outbounds":[{"link":"vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&security=tls"}]}}]}`
	if err := os.WriteFile(filepath.Join(syncDir, "sync-keys.json"), []byte(payload), 0644); err != nil {
		t.Fatal(err)
	}

	disc := FindBlookConfig(tmp)
	if !disc.BlookAvailable || disc.SubURL != BlookAutoURL || disc.BlookNodeCount != 1 {
		t.Fatalf("unexpected FindBlookConfig result: %+v", disc)
	}
}

func TestLiveBlookSyncKeysExcludesAllWhitelist(t *testing.T) {
	if os.Getenv("GRAV_LIVE_BLOOK") != "1" {
		t.Skip("set GRAV_LIVE_BLOOK=1 to inspect host Blook sync-keys.json")
	}
	nodes, src, err := LoadBlookNodes()
	if err != nil {
		t.Fatalf("LoadBlookNodes failed: %v", err)
	}
	for _, n := range nodes {
		if IsWhitelistNode(n) {
			t.Fatalf("whitelist node leaked: %+v", n)
		}
		if len(n.Name) > 0 && (n.Name == "Blook RU (ledwl)" || n.Name == "Blook SE (arnwl)" || n.Name == "Blook NL (amswl)" || n.Name == "Blook FI (helwl)") {
			t.Fatalf("Blook whitelist zone leaked: %s", n.Name)
		}
	}
	t.Logf("verified %d non-whitelist nodes from %s", len(nodes), src)
}

func TestParseBlookSyncKeysCanonicalDedup(t *testing.T) {
	sample := `{
		"keys": [
			{
				"id": "1",
				"zone": "fra",
				"reserve": false,
				"original": [{"country": "Germany", "countryCode": "de"}],
				"fragment": {"outbounds": [
					{"link": "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&security=tls&sni=cdn.example.com&alpn=h2&mode=stream-one#FragOne"},
					{"link": "vless://11111111-2222-3333-4444-555555555555@DE.EXAMPLE.COM:443?mode=stream-one&alpn=h2&sni=CDN.EXAMPLE.COM&security=tls&type=xhttp#FragTwo"},
					{"link": "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&security=tls&sni=cdn.example.com&alpn=h3&mode=stream-one#DistinctALPN"}
				]}
			}
		]
	}`

	nodes, err := ParseBlookSyncKeys([]byte(sample))
	if err != nil {
		t.Fatalf("ParseBlookSyncKeys failed: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 deduplicated nodes (canonical key ignores query order/case/fragment), got %d: %+v", len(nodes), nodes)
	}
	if nodes[0].ALPN != "h2" || nodes[1].ALPN != "h3" {
		t.Fatalf("unexpected ALPN values after canonical dedup: %+v", nodes)
	}
}

func TestLoadBlookNodesRejectsOversizedFile(t *testing.T) {
	tmp := t.TempDir()
	syncDir := filepath.Join(tmp, "sync")
	if err := os.MkdirAll(syncDir, 0755); err != nil {
		t.Fatal(err)
	}
	syncPath := filepath.Join(syncDir, "sync-keys.json")

	f, err := os.Create(syncPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxBlookSyncFileBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	if _, _, err := LoadBlookNodes(tmp); err == nil {
		t.Fatal("expected LoadBlookNodes to reject file exceeding 16 MiB cap")
	}

	prevCap := maxBlookSyncFileBytes
	maxBlookSyncFileBytes = 64
	t.Cleanup(func() { maxBlookSyncFileBytes = prevCap })

	payload := `{"keys":[{"zone":"fra","original":[{"countryCode":"de"}],"fragment":{"outbounds":[{"link":"vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&security=tls"}]}}]}`
	if err := os.WriteFile(syncPath, []byte(payload), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadBlookNodes(tmp); err == nil {
		t.Fatal("expected LoadBlookNodes to reject file exceeding configured cap")
	}
}
