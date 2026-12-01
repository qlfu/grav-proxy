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
				"original": [{"country": "NL WL", "countryCode": "nlwl"}],
				"fragment": {"outbounds": [
					{"link": "vless://11111111-2222-3333-4444-555555555555@wl1.example.com:443?type=xhttp&security=tls&mode=packet-up&extra=%7B%22blookXhttpUpload%22%3Atrue%7D"},
					{"link": "vless://11111111-2222-3333-4444-555555555555@wl2.example.com:443?type=xhttp&security=tls&mode=packet-up&extra=%7B%22noGRPCHeader%22%3Atrue%7D"}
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
		t.Fatalf("expected 4 usable non-RU non-custom nodes, got %d: %+v", len(nodes), nodes)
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
	if nodes[3].Server != "wl2.example.com" {
		t.Fatalf("expected non-custom wl fallback last, got %+v", nodes[3])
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
