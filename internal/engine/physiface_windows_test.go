package engine

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestPhysIfaceWindowsStructLayouts(t *testing.T) {
	if got := unsafe.Sizeof(rawSockaddrInet{}); got != 28 {
		t.Fatalf("sizeof(rawSockaddrInet) = %d, want 28", got)
	}
	if got := unsafe.Sizeof(ipAddressPrefix{}); got != 32 {
		t.Fatalf("sizeof(ipAddressPrefix) = %d, want 32", got)
	}
	if got := unsafe.Offsetof(ipAddressPrefix{}.PrefixLength); got != 28 {
		t.Fatalf("offsetof(ipAddressPrefix.PrefixLength) = %d, want 28", got)
	}

	var fwd mibIPForwardRow2
	if got := unsafe.Sizeof(fwd); got != 104 {
		t.Fatalf("sizeof(mibIPForwardRow2) = %d, want 104", got)
	}
	if got := unsafe.Offsetof(fwd.InterfaceIndex); got != 8 {
		t.Fatalf("offsetof(mibIPForwardRow2.InterfaceIndex) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(fwd.DestinationPrefix); got != 12 {
		t.Fatalf("offsetof(mibIPForwardRow2.DestinationPrefix) = %d, want 12", got)
	}
	if got := unsafe.Offsetof(fwd.Metric); got != 84 {
		t.Fatalf("offsetof(mibIPForwardRow2.Metric) = %d, want 84", got)
	}
	if got := unsafe.Offsetof(fwd.Loopback); got != 92 {
		t.Fatalf("offsetof(mibIPForwardRow2.Loopback) = %d, want 92", got)
	}

	var fwdTab mibIPForwardTable2
	if got := unsafe.Sizeof(fwdTab); got != 112 {
		t.Fatalf("sizeof(mibIPForwardTable2) = %d, want 112", got)
	}
	if got := unsafe.Offsetof(fwdTab.table); got != 8 {
		t.Fatalf("offsetof(mibIPForwardTable2.table) = %d, want 8", got)
	}

	var ifRow mibIfRow2
	if got := unsafe.Sizeof(ifRow); got != 1352 {
		t.Fatalf("sizeof(mibIfRow2) = %d, want 1352", got)
	}
	if got := unsafe.Offsetof(ifRow.alias); got != 28 {
		t.Fatalf("offsetof(mibIfRow2.alias) = %d, want 28", got)
	}
	if got := unsafe.Offsetof(ifRow.description); got != 542 {
		t.Fatalf("offsetof(mibIfRow2.description) = %d, want 542", got)
	}
	if got := unsafe.Offsetof(ifRow.Type); got != 1128 {
		t.Fatalf("offsetof(mibIfRow2.Type) = %d, want 1128", got)
	}
	if got := unsafe.Offsetof(ifRow.OperStatus); got != 1156 {
		t.Fatalf("offsetof(mibIfRow2.OperStatus) = %d, want 1156", got)
	}
	if got := unsafe.Offsetof(ifRow.MediaConnectState); got != 1164 {
		t.Fatalf("offsetof(mibIfRow2.MediaConnectState) = %d, want 1164", got)
	}
	if got := unsafe.Offsetof(ifRow.TransmitLinkSpeed); got != 1192 {
		t.Fatalf("offsetof(mibIfRow2.TransmitLinkSpeed) = %d, want 1192", got)
	}

	var ipRow mibIPInterfaceRow
	if got := unsafe.Sizeof(ipRow); got != 168 {
		t.Fatalf("sizeof(mibIPInterfaceRow) = %d, want 168", got)
	}
	if got := unsafe.Offsetof(ipRow.InterfaceLUID); got != 8 {
		t.Fatalf("offsetof(mibIPInterfaceRow.InterfaceLUID) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(ipRow.Metric); got != 148 {
		t.Fatalf("offsetof(mibIPInterfaceRow.Metric) = %d, want 148", got)
	}
	if got := unsafe.Offsetof(ipRow.Connected); got != 156 {
		t.Fatalf("offsetof(mibIPInterfaceRow.Connected) = %d, want 156", got)
	}
}

func TestPhysVirtualAndVPNAdapterFiltering(t *testing.T) {
	const ifTypeEthernet uint32 = 6
	const ifTypeWiFi uint32 = 71

	cases := []struct {
		name        string
		ifType      uint32
		alias       string
		description string
		wantVirtual bool
	}{
		{"real-ethernet", ifTypeEthernet, "Ethernet", "Realtek PCIe GbE Family Controller", false},
		{"real-intel-eth", ifTypeEthernet, "Ethernet 2", "Intel(R) Ethernet Controller (3) I225-V", false},
		{"real-wifi", ifTypeWiFi, "Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz", false},
		{"real-wifi-ru", ifTypeWiFi, "Беспроводная сеть", "MediaTek Wi-Fi 6 MT7921 Wireless LAN Card", false},
		{"real-non-false-positive", ifTypeEthernet, "Newgate LAN", "Fortune Gigabit Adapter", false},

		{"type-loopback", ifTypeSoftwareLoopback, "Loopback", "Software Loopback Interface 1", true},
		{"type-prop-virtual", ifTypePropVirtual, "Ethernet 3", "Custom Virtual Adapter", true},
		{"type-tunnel", ifTypeTunnel, "Local Area Connection", "Microsoft Tunnel Adapter", true},

		{"gravproxy-exact", ifTypeEthernet, "GravProxy", "Wintun Userspace Tunnel", true},
		{"gravproxy-numbered", ifTypeEthernet, "GravProxy 2", "Adapter", true},
		{"sing-tun", ifTypeEthernet, "sing-tun", "sing-tun adapter", true},
		{"wintun-desc", ifTypeEthernet, "Local Area Connection 4", "Wintun Userspace Tunnel", true},
		{"wireguard-alias", ifTypeEthernet, "wg0", "WireGuard Tunnel", true},
		{"wireguard-short", ifTypeEthernet, "wg-home", "Generic Tunnel", true},
		{"wireguard-exact", ifTypeEthernet, "wg", "Generic Adapter", true},
		{"tailscale", ifTypeEthernet, "Tailscale", "Tailscale Tunnel", true},
		{"amneziawg", ifTypeEthernet, "AmneziaWG", "AmneziaWG Tunnel", true},
		{"openvpn-tap", ifTypeEthernet, "OpenVPN TAP-Windows6", "TAP-Windows Adapter V9", true},
		{"hyperv-wsl", ifTypeEthernet, "vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", true},
		{"utun", ifTypeEthernet, "utun0", "Tunnel Device", true},
		{"happ", ifTypeEthernet, "Happ TUN", "Adapter", true},
		{"clash", ifTypeEthernet, "Clash", "Meta Adapter", true},
		{"v2ray", ifTypeEthernet, "v2rayN", "Adapter", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isVirtualOrVPNAdapter(tc.ifType, tc.alias, tc.description); got != tc.wantVirtual {
				t.Fatalf("isVirtualOrVPNAdapter(%d, %q, %q) = %v, want %v", tc.ifType, tc.alias, tc.description, got, tc.wantVirtual)
			}
		})
	}
}

func TestPhysDNSDialNetworkV4(t *testing.T) {
	cases := []struct {
		network string
		want    string
	}{
		{"tcp", "tcp4"},
		{"tcp4", "tcp4"},
		{"tcp6", "tcp4"},
		{"TCP", "tcp4"},
		{"  tcp  ", "tcp4"},
		{"udp", "udp4"},
		{"udp4", "udp4"},
		{"udp6", "udp4"},
		{"", "udp4"},
	}
	for _, tc := range cases {
		if got := dnsDialNetworkV4(tc.network); got != tc.want {
			t.Errorf("dnsDialNetworkV4(%q) = %q, want %q", tc.network, got, tc.want)
		}
	}
}

func TestPhysIsDefaultIPv4Prefix(t *testing.T) {
	var defV4 ipAddressPrefix
	defV4.RawPrefix.Family = windows.AF_INET
	defV4.PrefixLength = 0
	if !isDefaultIPv4Prefix(&defV4) {
		t.Fatal("expected 0.0.0.0/0 AF_INET to be default IPv4 prefix")
	}

	nonZeroLen := defV4
	nonZeroLen.PrefixLength = 8
	if isDefaultIPv4Prefix(&nonZeroLen) {
		t.Fatal("expected /8 prefix not to be default IPv4 prefix")
	}

	nonZeroIP := defV4
	(*windows.RawSockaddrInet4)(unsafe.Pointer(&nonZeroIP.RawPrefix)).Addr = [4]byte{10, 0, 0, 0}
	if isDefaultIPv4Prefix(&nonZeroIP) {
		t.Fatal("expected 10.0.0.0/0 not to be default IPv4 prefix")
	}

	v6 := defV4
	v6.RawPrefix.Family = windows.AF_INET6
	if isDefaultIPv4Prefix(&v6) {
		t.Fatal("expected AF_INET6 not to be default IPv4 prefix")
	}
}

func TestPhysicalInterfaceRouteMetricSkipsErrorsAndDisconnected(t *testing.T) {
	orig := getIPInterfaceEntryFn
	t.Cleanup(func() { getIPInterfaceEntryFn = orig })

	getIPInterfaceEntryFn = func(row *mibIPInterfaceRow) uintptr {
		return 1168 // ERROR_NOT_FOUND
	}
	if _, ok := physicalInterfaceRouteMetric(10, 42); ok {
		t.Fatal("expected GetIpInterfaceEntry error to skip candidate")
	}

	getIPInterfaceEntryFn = func(row *mibIPInterfaceRow) uintptr {
		row.Connected = false
		row.Metric = 5
		return 0
	}
	if _, ok := physicalInterfaceRouteMetric(10, 42); ok {
		t.Fatal("expected disconnected interface to be skipped")
	}

	getIPInterfaceEntryFn = func(row *mibIPInterfaceRow) uintptr {
		if row.Family != windows.AF_INET || row.InterfaceLUID != 42 {
			t.Errorf("unexpected ipRow query: family=%d luid=%d", row.Family, row.InterfaceLUID)
		}
		row.Connected = true
		row.Metric = 25
		return 0
	}
	metric, ok := physicalInterfaceRouteMetric(10, 42)
	if !ok || metric != 35 {
		t.Fatalf("physicalInterfaceRouteMetric = (%d, %v), want (35, true)", metric, ok)
	}
}
