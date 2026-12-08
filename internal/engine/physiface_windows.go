package engine

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable2  = modIphlpapi.NewProc("GetIpForwardTable2")
	procFreeMibTable        = modIphlpapi.NewProc("FreeMibTable")
	procGetIfEntry2         = modIphlpapi.NewProc("GetIfEntry2")
	procGetIpInterfaceEntry = modIphlpapi.NewProc("GetIpInterfaceEntry")

	defaultPhysicalInterfaceFn = DefaultPhysicalInterface
	interfaceByNameFn          = net.InterfaceByName
	resolveIPv4BypassTUNFn     = ResolveIPv4BypassTUN
	getIPInterfaceEntryFn      = func(row *mibIPInterfaceRow) uintptr {
		r, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(row)))
		return r
	}
)

const (
	winIPUnicastIF   = 31
	winIPv6UnicastIF = 31

	ifOperStatusUp         uint32 = 1
	ifTypeSoftwareLoopback uint32 = 24
	ifTypePropVirtual      uint32 = 53
	ifTypeTunnel           uint32 = 131

	mediaConnectStateDisconnected uint32 = 2

	ifMaxStringSize        = 256
	ifMaxPhysAddressLength = 32
	scopeLevelCount        = 16
)

type rawSockaddrInet struct {
	Family uint16
	data   [26]byte
}

type ipAddressPrefix struct {
	RawPrefix    rawSockaddrInet
	PrefixLength uint8
	_            [3]byte
}

type mibIPForwardRow2 struct {
	InterfaceLUID        uint64
	InterfaceIndex       uint32
	DestinationPrefix    ipAddressPrefix
	NextHop              rawSockaddrInet
	SitePrefixLength     uint8
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             bool
	AutoconfigureAddress bool
	Publish              bool
	Immortal             bool
	Age                  uint32
	Origin               uint32
}

type mibIPForwardTable2 struct {
	numEntries uint32
	_          uint32
	table      [1]mibIPForwardRow2
}

type mibIfRow2 struct {
	InterfaceLUID               uint64
	InterfaceIndex              uint32
	InterfaceGUID               windows.GUID
	alias                       [ifMaxStringSize + 1]uint16
	description                 [ifMaxStringSize + 1]uint16
	physicalAddressLength       uint32
	physicalAddress             [ifMaxPhysAddressLength]byte
	permanentPhysicalAddress    [ifMaxPhysAddressLength]byte
	MTU                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags uint8
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGUID                 windows.GUID
	ConnectionType              uint32
	_                           uint32
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

type mibIPInterfaceRow struct {
	Family                               uint16
	_                                    [6]byte
	InterfaceLUID                        uint64
	InterfaceIndex                       uint32
	MaxReassemblySize                    uint32
	InterfaceIdentifier                  uint64
	MinRouterAdvertisementInterval       uint32
	MaxRouterAdvertisementInterval       uint32
	AdvertisingEnabled                   bool
	ForwardingEnabled                    bool
	WeakHostSend                         bool
	WeakHostReceive                      bool
	UseAutomaticMetric                   bool
	UseNeighborUnreachabilityDetection   bool
	ManagedAddressConfigurationSupported bool
	OtherStatefulConfigurationSupported  bool
	AdvertiseDefaultRoute                bool
	RouterDiscoveryBehavior              int32
	DadTransmits                         uint32
	BaseReachableTime                    uint32
	RetransmitTime                       uint32
	PathMTUDiscoveryTimeout              uint32
	LinkLocalAddressBehavior             int32
	LinkLocalAddressTimeout              uint32
	ZoneIndices                          [scopeLevelCount]uint32
	SitePrefixLength                     uint32
	Metric                               uint32
	NLMTU                                uint32
	Connected                            bool
	SupportsWakeUpPatterns               bool
	SupportsNeighborDiscovery            bool
	SupportsRouterDiscovery              bool
	ReachableTime                        uint32
	TransmitOffload                      uint8
	ReceiveOffload                       uint8
	DisableDefaultRoutes                 bool
}

var virtualAdapterSubstrings = []string{
	strings.ToLower(DefaultTUNInterfaceName),
	"sing-tun",
	"sing-box",
	"wintun",
	"wireguard",
	"tailscale",
	"amnezia",
	"openvpn",
	"tap-windows",
	"tap0901",
	"vethernet",
	"hyper-v",
	"wsl",
	"happ",
	"clash",
	"v2ray",
	"nekoray",
	"nekobox",
	"mihomo",
	"xray",
	"zerotier",
	"radmin vpn",
	"hamachi",
	"nordlynx",
	"protonvpn",
	"mullvad",
	"cloudflare warp",
}

func hasVirtualAdapterToken(s string) bool {
	tokens := strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	for _, tok := range tokens {
		if tok == "wg" || tok == "utun" || tok == "tun" || tok == "tap" {
			return true
		}
		for _, pfx := range []string{"wg", "utun", "tun", "tap"} {
			if strings.HasPrefix(tok, pfx) && len(tok) > len(pfx) && isAllDigits(tok[len(pfx):]) {
				return true
			}
		}
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isVirtualOrVPNName(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" {
		return false
	}
	for _, sub := range virtualAdapterSubstrings {
		if strings.Contains(low, sub) {
			return true
		}
	}
	return hasVirtualAdapterToken(low)
}

func isVirtualOrVPNAdapter(ifType uint32, alias, description string) bool {
	switch ifType {
	case ifTypeSoftwareLoopback, ifTypePropVirtual, ifTypeTunnel:
		return true
	}
	return isVirtualOrVPNName(alias) || isVirtualOrVPNName(description)
}

func isGravProxyTUNInterface(iface *net.Interface) bool {
	if iface == nil {
		return true
	}
	if isVirtualOrVPNName(iface.Name) {
		return true
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		if ipNet.IP.String() == "172.19.0.1" {
			return true
		}
	}
	return false
}

func isDefaultIPv4Prefix(pfx *ipAddressPrefix) bool {
	if pfx.PrefixLength != 0 || pfx.RawPrefix.Family != windows.AF_INET {
		return false
	}
	addr4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&pfx.RawPrefix)).Addr
	return addr4 == [4]byte{0, 0, 0, 0}
}

func DefaultPhysicalInterface() (name string, index int) {
	var table *mibIPForwardTable2
	r, _, _ := procGetIpForwardTable2.Call(uintptr(windows.AF_INET), uintptr(unsafe.Pointer(&table)))
	if r != 0 || table == nil {
		return "", 0
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(table)))

	if table.numEntries == 0 {
		return "", 0
	}
	rows := unsafe.Slice(&table.table[0], table.numEntries)

	type cand struct {
		ifIndex int
		metric  uint64
	}
	var cands []cand
	for i := range rows {
		row := &rows[i]
		if row.Loopback || !isDefaultIPv4Prefix(&row.DestinationPrefix) {
			continue
		}
		if row.InterfaceLUID == 0 && row.InterfaceIndex == 0 {
			continue
		}

		var ifRow mibIfRow2
		ifRow.InterfaceLUID = row.InterfaceLUID
		if ifRow.InterfaceLUID == 0 {
			ifRow.InterfaceIndex = row.InterfaceIndex
		}
		if rIf, _, _ := procGetIfEntry2.Call(uintptr(unsafe.Pointer(&ifRow))); rIf != 0 {
			continue
		}
		if ifRow.OperStatus != ifOperStatusUp || ifRow.MediaConnectState == mediaConnectStateDisconnected {
			continue
		}

		alias := windows.UTF16ToString(ifRow.alias[:])
		desc := windows.UTF16ToString(ifRow.description[:])
		if isVirtualOrVPNAdapter(ifRow.Type, alias, desc) {
			continue
		}

		totalMetric, ok := physicalInterfaceRouteMetric(row.Metric, ifRow.InterfaceLUID)
		if !ok {
			continue
		}

		cands = append(cands, cand{
			ifIndex: int(ifRow.InterfaceIndex),
			metric:  totalMetric,
		})
	}
	sort.SliceStable(cands, func(i, j int) bool {
		return cands[i].metric < cands[j].metric
	})

	for _, c := range cands {
		iface, err := net.InterfaceByIndex(c.ifIndex)
		if err != nil || iface == nil {
			continue
		}
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isGravProxyTUNInterface(iface) {
			continue
		}
		return iface.Name, iface.Index
	}
	return "", 0
}

func physicalInterfaceRouteMetric(routeMetric uint32, luid uint64) (uint64, bool) {
	var ipRow mibIPInterfaceRow
	ipRow.Family = windows.AF_INET
	ipRow.InterfaceLUID = luid
	if getIPInterfaceEntryFn(&ipRow) != 0 || !ipRow.Connected {
		return 0, false
	}
	return uint64(routeMetric) + uint64(ipRow.Metric), true
}

func DefaultPhysicalInterfaceName() string {
	name, _ := defaultPhysicalInterfaceFn()
	return name
}

func DefaultPhysicalInterfaceIndex() int {
	_, idx := defaultPhysicalInterfaceFn()
	return idx
}

func bindSocketToInterfaceV4(ifIndex int) func(network, address string, c syscall.RawConn) error {
	if ifIndex <= 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(ifIndex))
			idx := *(*uint32)(unsafe.Pointer(&b[0]))
			sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, winIPUnicastIF, int(idx))
		}); err != nil {
			return err
		}
		return sockErr
	}
}

func bindSocketToInterface(ifIndex int) func(network, address string, c syscall.RawConn) error {
	if ifIndex <= 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		host, _, _ := net.SplitHostPort(address)
		isV6 := false
		if addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]")); err == nil && addr.Is6() && !addr.Is4In6() {
			isV6 = true
		}
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if isV6 {
				sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, winIPv6UnicastIF, ifIndex)
				return
			}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(ifIndex))
			idx := *(*uint32)(unsafe.Pointer(&b[0]))
			sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, winIPUnicastIF, int(idx))
		}); err != nil {
			return err
		}
		return sockErr
	}
}

func dnsDialNetworkV4(network string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(network)), "tcp") {
		return "tcp4"
	}
	return "udp4"
}

func ResolveIPv4BypassTUN(ctx context.Context, host string) []string {
	h := strings.TrimSpace(host)
	if h == "" {
		return nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		if addr.Is4() {
			return []string{addr.String()}
		}
		return nil
	}

	_, ifIdx := defaultPhysicalInterfaceFn()
	dnsServers := []string{"77.88.8.8:53", "1.1.1.1:53"}
	qCtx, qCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	resCh := make(chan []string, len(dnsServers))
	for _, dnsAddr := range dnsServers {
		go func(server string) {
			r := &net.Resolver{
				PreferGo: true,
				Dial: func(dCtx context.Context, network, _ string) (net.Conn, error) {
					d := &net.Dialer{
						Timeout: 1500 * time.Millisecond,
						Control: bindSocketToInterfaceV4(ifIdx),
					}
					return d.DialContext(dCtx, dnsDialNetworkV4(network), server)
				},
			}
			ips, err := r.LookupIP(qCtx, "ip4", h)
			if err == nil && len(ips) > 0 {
				resCh <- dedupeIPv4Strings(ips)
				return
			}
			resCh <- nil
		}(dnsAddr)
	}
	for range dnsServers {
		if ips := <-resCh; len(ips) > 0 {
			qCancel()
			return ips
		}
	}
	qCancel()

	if ctx.Err() != nil {
		return nil
	}
	fbCtx, fbCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer fbCancel()
	ips, err := net.DefaultResolver.LookupIP(fbCtx, "ip4", h)
	if err != nil || len(ips) == 0 {
		return nil
	}
	return dedupeIPv4Strings(ips)
}

func dedupeIPv4Strings(ips []net.IP) []string {
	seen := make(map[string]struct{}, len(ips))
	var out []string
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		s := v4.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func CheckPhysicalInternet(ctx context.Context) bool {
	_, ifIdx := defaultPhysicalInterfaceFn()
	if ifIdx <= 0 {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
	defer cancel()

	targets := []string{"77.88.8.8:53", "1.1.1.1:443", "8.8.8.8:53"}
	resCh := make(chan bool, len(targets))
	for _, addr := range targets {
		go func(target string) {
			d := &net.Dialer{
				Timeout: 2 * time.Second,
				Control: bindSocketToInterfaceV4(ifIdx),
			}
			conn, err := d.DialContext(probeCtx, "tcp4", target)
			if err == nil {
				_ = conn.Close()
				resCh <- true
				return
			}
			resCh <- false
		}(addr)
	}
	for range targets {
		if <-resCh {
			cancel()
			return true
		}
	}
	return false
}
