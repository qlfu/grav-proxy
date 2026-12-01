package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	xraycore "github.com/xtls/xray-core/core"
	xrayserial "github.com/xtls/xray-core/infra/conf/serial"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/http"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"

	"github.com/qlfu/grav-proxy/internal/happ"
)

func NeedsXray(ep happ.Endpoint) bool {
	return ep.Kind == happ.KindVLESS && (ep.Transport == "xhttp" || ep.Transport == "splithttp")
}

func BuildXrayOutboundMap(ep happ.Endpoint, tag string) map[string]any {
	if ep.Kind != happ.KindVLESS {
		return nil
	}

	user := map[string]any{
		"id":         ep.UUID,
		"encryption": "none",
	}
	if ep.Flow != "" {
		user["flow"] = ep.Flow
	}

	network := ep.Transport
	if network == "" {
		network = "tcp"
	} else if network == "splithttp" {
		network = "xhttp"
	}

	stream := map[string]any{
		"network": network,
		"sockopt": map[string]any{
			"domainStrategy": "UseIPv4",
		},
	}

	if network == "xhttp" {
		mode := ep.XHTTPMode
		if mode == "" {
			mode = "auto"
		}
		xhttp := map[string]any{
			"path": defaultSlash(ep.Path),
			"mode": mode,
		}
		host := strings.TrimSpace(ep.Host)
		if extraObj, extraHost := sanitizeXHTTPExtra(ep.XHTTPExtra); extraObj != nil {
			xhttp["extra"] = extraObj
			if host == "" && extraHost != "" {
				host = extraHost
			}
		}
		if host != "" {
			xhttp["host"] = host
		}
		stream["xhttpSettings"] = xhttp
	}

	if ep.Security == "reality" || ep.PBK != "" {
		sni := ep.SNI
		if sni == "" {
			sni = ep.Server
		}
		fp := ep.FP
		if fp == "" {
			fp = "chrome"
		}
		stream["security"] = "reality"
		stream["realitySettings"] = map[string]any{
			"serverName":  sni,
			"fingerprint": fp,
			"publicKey":   ep.PBK,
			"shortId":     ep.SID,
		}
	} else if ep.Security == "tls" {
		sni := ep.SNI
		if sni == "" {
			sni = ep.Server
		}
		fp := ep.FP
		if fp == "" {
			fp = "chrome"
		}
		tlsSettings := map[string]any{
			"serverName":  sni,
			"fingerprint": fp,
		}
		if ep.ALPN != "" {
			var alpns []string
			for _, part := range strings.Split(ep.ALPN, ",") {
				if p := strings.TrimSpace(part); p != "" {
					alpns = append(alpns, p)
				}
			}
			if len(alpns) > 0 {
				tlsSettings["alpn"] = alpns
			}
		}
		stream["security"] = "tls"
		stream["tlsSettings"] = tlsSettings
	}

	return map[string]any{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []any{
				map[string]any{
					"address": ep.Server,
					"port":    ep.Port,
					"users":   []any{user},
				},
			},
		},
		"streamSettings": stream,
	}
}

func sanitizeXHTTPExtra(raw string) (map[string]any, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil || len(m) == 0 {
		return nil, ""
	}
	var extractedHost string
	if hdrs, ok := m["headers"].(map[string]any); ok {
		for k, v := range hdrs {
			if strings.EqualFold(k, "host") {
				if s, ok := v.(string); ok && extractedHost == "" {
					extractedHost = strings.TrimSpace(s)
				}
				delete(hdrs, k)
			}
		}
		if len(hdrs) == 0 {
			delete(m, "headers")
		}
	}
	return m, extractedHost
}

func BuildXrayConfigJSON(ep happ.Endpoint, listenPort int, logLevel string) ([]byte, error) {
	if logLevel == "" {
		logLevel = "warning"
	}
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 28080
	}
	out := BuildXrayOutboundMap(ep, "vps-out")
	if out == nil {
		return nil, fmt.Errorf("unsupported xray endpoint kind: %s", ep.Kind)
	}
	cfg := map[string]any{
		"log": map[string]any{"access": "none", "loglevel": logLevel},
		"inbounds": []any{
			map[string]any{
				"tag":      "ag-in",
				"listen":   "127.0.0.1",
				"port":     listenPort,
				"protocol": "mixed",
				"settings": map[string]any{"auth": "noauth", "udp": true},
			},
		},
		"outbounds": []any{
			out,
			map[string]any{"tag": "direct-out", "protocol": "freedom"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{
					"type":        "field",
					"domain":      []string{"domain:localhost", "domain:local", "domain:lan"},
					"outboundTag": "direct-out",
				},
				map[string]any{
					"type":        "field",
					"ip":          privateCIDRs(),
					"outboundTag": "direct-out",
				},
			},
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func ParseXrayConfig(cfgJSON []byte) (*xraycore.Config, error) {
	return xrayserial.LoadJSONConfig(bytes.NewReader(cfgJSON))
}

func startXrayFromConfig(cfgJSON []byte) (*xraycore.Instance, error) {
	pbCfg, err := ParseXrayConfig(cfgJSON)
	if err != nil {
		return nil, fmt.Errorf("invalid xray config: %w", err)
	}
	inst, err := xraycore.New(pbCfg)
	if err != nil {
		return nil, fmt.Errorf("xray init failed: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, fmt.Errorf("xray start failed: %w", err)
	}
	return inst, nil
}

func probeXrayBatch(ctx context.Context, nodes []happ.Endpoint) ([]VlessProbeResult, error) {
	ports, err := ReserveLoopbackPorts(len(nodes))
	if err != nil {
		return nil, err
	}
	inbounds := make([]any, 0, len(nodes))
	outbounds := make([]any, 0, len(nodes)+1)
	rules := make([]any, 0, len(nodes))
	for i, n := range nodes {
		inTag := fmt.Sprintf("in-%d", i)
		outTag := fmt.Sprintf("out-%d", i)
		inbounds = append(inbounds, map[string]any{
			"tag":      inTag,
			"listen":   "127.0.0.1",
			"port":     ports[i],
			"protocol": "mixed",
			"settings": map[string]any{"auth": "noauth", "udp": false},
		})
		outbounds = append(outbounds, BuildXrayOutboundMap(n, outTag))
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{inTag},
			"outboundTag": outTag,
		})
	}
	outbounds = append(outbounds, map[string]any{"tag": "direct-out", "protocol": "freedom"})

	cfgBytes, err := json.Marshal(map[string]any{
		"log":       map[string]any{"access": "none", "loglevel": "error"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          rules,
		},
	})
	if err != nil {
		return nil, err
	}

	inst, err := startXrayFromConfig(cfgBytes)
	if err != nil {
		return nil, err
	}
	defer inst.Close()

	if err := waitPortsReady(ports, 3*time.Second); err != nil {
		return nil, err
	}

	res := make([]VlessProbeResult, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(idx int, ep happ.Endpoint, port int) {
			defer wg.Done()
			res[idx] = probeSingleVlessNode(ctx, ep, port)
		}(i, n, ports[i])
	}
	wg.Wait()
	return res, nil
}
