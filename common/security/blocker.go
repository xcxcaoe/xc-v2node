package security

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	ipsetV4Name      = "xc_ng_v4"
	ipsetV6Name      = "xc_ng_v6"
	ipsetAllowV4Name = "xc_ng_allow_v4"
	ipsetAllowV6Name = "xc_ng_allow_v6"
	iptChain         = "XC_NODEGUARD"
	nftTableName     = "xc_nodeguard"
	nftChainName     = "input"
	nftSetAllowV4    = "allow_v4_ip"
	nftSetAllowV6    = "allow_v6_ip"
	nftSetV4IP       = "block_v4_ip"
	nftSetV4Net      = "block_v4_net"
	nftSetV6IP       = "block_v6_ip"
	nftSetV6Net      = "block_v6_net"
	BlockLogPrefix   = "XC_NG_BLK "
	maxBlockElems    = 4096
)

type blocklistState struct {
	mu           sync.RWMutex
	applyMu      sync.Mutex
	fwSyncMu     sync.Mutex
	addrs        map[netip.Addr]struct{}
	protected    map[netip.Addr]struct{}
	prefixes     []netip.Prefix
	lastRaw      []string
	lastProt     []string
	lastHash     string
	lastAction   string
	fwBackend    string // "", "nft", "ipset"
	fwConfigured bool
	memDrops     atomic.Uint64
}

// FirewallStatus 描述本机 NodeGuard 防火墙联防实时运行态势（用于心跳可视化回传）。
type FirewallStatus struct {
	Backend        string `json:"backend"`
	RulesCount     int    `json:"rules_count"`
	DroppedPackets uint64 `json:"dropped_packets"`
	DroppedBytes   uint64 `json:"dropped_bytes"`
}

var globalBlocker = &blocklistState{
	addrs:     make(map[netip.Addr]struct{}),
	protected: make(map[netip.Addr]struct{}),
}

// IsBlockedIP 快速判断单个 IP 是否处于面板联防封禁名单内（内存零锁争用读；受保护节点机/解锁机绝对优先放行）。
func IsBlockedIP(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	globalBlocker.mu.RLock()
	if _, ok := globalBlocker.protected[addr]; ok {
		globalBlocker.mu.RUnlock()
		return false
	}
	globalBlocker.mu.RUnlock()
	if IsLocallyDropped(addr) {
		globalBlocker.memDrops.Add(1)
		return true
	}
	globalBlocker.mu.RLock()
	defer globalBlocker.mu.RUnlock()
	if _, ok := globalBlocker.addrs[addr]; ok {
		globalBlocker.memDrops.Add(1)
		return true
	}
	for _, p := range globalBlocker.prefixes {
		if p.Contains(addr) {
			globalBlocker.memDrops.Add(1)
			return true
		}
	}
	return false
}

func localInterfaceIPs() []netip.Addr {
	var out []netip.Addr
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, ia := range ifaces {
		var ip net.IP
		switch v := ia.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out
}

var (
	localDnsIPCacheMu sync.Mutex
	localDnsIPCacheAt time.Time
	localDnsIPCache   []netip.Addr
	ipv4ExtractRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6ExtractRe     = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}`)
)

// ExtractPublicIPsFromText 从配置文本（resolv.conf / dnsmasq / smartdns / Glass Prism JSON）安全提取全部有效公网 IPv4 与 IPv6。
func ExtractPublicIPsFromText(text string) []netip.Addr {
	if text == "" {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	addCandidate := func(raw string) {
		raw = strings.Trim(strings.TrimSpace(raw), "[]")
		if raw == "" {
			return
		}
		a, err := netip.ParseAddr(raw)
		if err != nil {
			return
		}
		a = a.Unmap()
		if !IsPublicIP(a.String()) {
			return
		}
		if a.Is4() {
			// 跳过网络号/广播占位符（如 .0 / .255 结尾多为路由段而非单机解锁服务器）
			b := a.As4()
			if b[3] == 0 || b[3] == 255 {
				return
			}
		} else if a.Is6() {
			// 跳过纯前缀网络号（末尾 64 位全 0 多为路由前缀而非单机地址）
			b := a.As16()
			allZeroHost := true
			for i := 8; i < 16; i++ {
				if b[i] != 0 {
					allZeroHost = false
					break
				}
			}
			if allZeroHost {
				return
			}
		}
		seen[a] = struct{}{}
	}
	for _, raw := range ipv4ExtractRe.FindAllString(text, 2048) {
		addCandidate(raw)
	}
	for _, raw := range ipv6ExtractRe.FindAllString(text, 2048) {
		if strings.Count(raw, ":") >= 2 {
			addCandidate(raw)
		}
	}
	out := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// localDnsUnlockIPs 自动扫描本机 /etc/resolv.conf、dnsmasq/smartdns 与 Glass Prism DNS 解锁配置中的所有解锁/分流服务器 IPv4/IPv6，
// 确保现有及未来任意新增的 DNS 解锁服务器永不被节点机防火墙或动态黑洞误杀（30 秒缓存零开销）。
func localDnsUnlockIPs() []netip.Addr {
	if runtime.GOOS != "linux" {
		return nil
	}
	localDnsIPCacheMu.Lock()
	defer localDnsIPCacheMu.Unlock()
	if time.Since(localDnsIPCacheAt) < 30*time.Second && localDnsIPCache != nil {
		return append([]netip.Addr(nil), localDnsIPCache...)
	}
	paths := []string{
		"/etc/resolv.conf",
		"/etc/dnsmasq.conf",
		"/etc/smartdns/smartdns.conf",
		"/etc/prismdns/dnsmasq-routes.conf",
		"/etc/prismdns/client-egress-policy.json",
		"/var/lib/prismdns/bootstrap.json",
		"/var/lib/prism-enhancer/ip-configs.json",
		"/var/lib/prism-enhancer/transports.json",
		"/var/lib/prism-enhancer/failover-rules.json",
	}
	if matches, err := filepath.Glob("/etc/dnsmasq.d/*.conf"); err == nil {
		paths = append(paths, matches...)
	}
	seen := make(map[netip.Addr]struct{})
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() || fi.Size() <= 0 || fi.Size() > 2*1024*1024 {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, a := range ExtractPublicIPsFromText(string(b)) {
			seen[a] = struct{}{}
		}
	}
	out := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	localDnsIPCache = out
	localDnsIPCacheAt = time.Now()
	return append([]netip.Addr(nil), out...)
}

// LocalDnsUnlockIPStrings 返回本机自动发现的 DNS/Glass Prism 解锁机公网 IP 字符串列表（供心跳自动上报面板同步全网白名单）。
func LocalDnsUnlockIPStrings() []string {
	ips := localDnsUnlockIPs()
	if len(ips) == 0 {
		return nil
	}
	limit := len(ips)
	if limit > 48 {
		limit = 48
	}
	out := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, ips[i].String())
	}
	return out
}

func buildProtectedSet(protectedRaw []string) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	add := func(a netip.Addr) {
		a = a.Unmap()
		if a.IsValid() {
			seen[a] = struct{}{}
		}
	}
	for _, a := range localInterfaceIPs() {
		add(a)
	}
	for _, a := range localDnsUnlockIPs() {
		add(a)
	}
	for _, raw := range protectedRaw {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if a, err := netip.ParseAddr(raw); err == nil {
			add(a)
		} else if p, err := netip.ParsePrefix(raw); err == nil {
			add(p.Addr())
		}
	}
	out := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	return out
}

// SanitizeBlocklist 清洗并过滤封禁列表，强制排除私网、本机网卡与受保护 IP（面板/白名单），返回 IPv4 与 IPv6 规范条目。
func SanitizeBlocklist(rawEntries []string, protectedRaw []string) (addrs map[netip.Addr]struct{}, prefixes []netip.Prefix, v4Elems []string, v6Elems []string) {
	addrs = make(map[netip.Addr]struct{})
	protected := buildProtectedSet(protectedRaw)
	isProtectedAddr := func(a netip.Addr) bool {
		for _, pa := range protected {
			if pa == a {
				return true
			}
		}
		return false
	}
	isProtectedPrefix := func(p netip.Prefix) bool {
		for _, pa := range protected {
			if p.Contains(pa) {
				return true
			}
		}
		return false
	}

	v4Seen := make(map[string]struct{})
	v6Seen := make(map[string]struct{})
	total := 0

	for _, item := range rawEntries {
		if total >= maxBlockElems {
			break
		}
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				continue
			}
			p = p.Masked()
			addr := p.Addr().Unmap()
			if !IsPublicIP(addr.String()) {
				continue
			}
			// 严防误封过宽网段（与面板高危探测主动防御库对齐：IPv4 最宽 /10，IPv6 最宽 /24；同时严格排除本机/自有入口）
			if addr.Is4() && p.Bits() < 10 {
				continue
			}
			if addr.Is6() && p.Bits() < 24 {
				continue
			}
			if isProtectedPrefix(p) {
				continue
			}
			s := p.String()
			if addr.Is4() {
				if _, dup := v4Seen[s]; dup {
					continue
				}
				v4Seen[s] = struct{}{}
				v4Elems = append(v4Elems, s)
			} else {
				if _, dup := v6Seen[s]; dup {
					continue
				}
				v6Seen[s] = struct{}{}
				v6Elems = append(v6Elems, s)
			}
			prefixes = append(prefixes, p)
			total++
			continue
		}

		a, err := netip.ParseAddr(item)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if !IsPublicIP(a.String()) || isProtectedAddr(a) {
			continue
		}
		s := a.String()
		if a.Is4() {
			if _, dup := v4Seen[s]; dup {
				continue
			}
			v4Seen[s] = struct{}{}
			v4Elems = append(v4Elems, s)
		} else {
			if _, dup := v6Seen[s]; dup {
				continue
			}
			v6Seen[s] = struct{}{}
			v6Elems = append(v6Elems, s)
		}
		addrs[a] = struct{}{}
		total++
	}
	sort.Strings(v4Elems)
	sort.Strings(v6Elems)
	return addrs, prefixes, v4Elems, v6Elems
}

// SplitDisjointElements 将清洗后的条目拆分为纯单 IP 与互不重叠的 CIDR 网段，
// 既让 nftables 单 IP 走 O(1) hash 集合，又避免旧版 nftables 0.9.x 出现 interval 冲突报错。
func SplitDisjointElements(elems []string) (ips []string, nets []string) {
	var parsedNets []netip.Prefix
	var parsedIPs []netip.Addr

	for _, raw := range elems {
		if strings.Contains(raw, "/") {
			if p, err := netip.ParsePrefix(raw); err == nil {
				parsedNets = append(parsedNets, p.Masked())
			}
		} else {
			if a, err := netip.ParseAddr(raw); err == nil {
				parsedIPs = append(parsedIPs, a.Unmap())
			}
		}
	}

	sort.Slice(parsedNets, func(i, j int) bool {
		if parsedNets[i].Bits() != parsedNets[j].Bits() {
			return parsedNets[i].Bits() < parsedNets[j].Bits()
		}
		return parsedNets[i].Addr().Less(parsedNets[j].Addr())
	})
	var keptNets []netip.Prefix
	for _, cand := range parsedNets {
		covered := false
		for _, prev := range keptNets {
			if prev.Contains(cand.Addr()) && prev.Bits() <= cand.Bits() {
				covered = true
				break
			}
		}
		if !covered {
			keptNets = append(keptNets, cand)
			nets = append(nets, cand.String())
		}
	}

	for _, ip := range parsedIPs {
		covered := false
		for _, p := range keptNets {
			if p.Contains(ip) {
				covered = true
				break
			}
		}
		if !covered {
			ips = append(ips, ip.String())
		}
	}
	sort.Strings(ips)
	sort.Strings(nets)
	return ips, nets
}

func normalizeBlockAction(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "reject":
		return "reject"
	case "tarpit":
		return "tarpit"
	default:
		return "drop"
	}
}

// ApplyBlocklist 更新内存封禁表，并在 Linux 上优先原子同步至原生 nftables（默认静默 DROP）。
func ApplyBlocklist(rawEntries []string, protectedRaw []string) {
	ApplyBlocklistWithAction(rawEntries, protectedRaw, "drop")
}

// TriggerLocalBlockSync 当本机动态黑洞新增威胁 IP 时，异步合并进内核防火墙（零阻塞热生效，锁内读取最新快照防旧快照覆盖）。
func TriggerLocalBlockSync() {
	go func() {
		globalBlocker.applyMu.Lock()
		defer globalBlocker.applyMu.Unlock()
		globalBlocker.mu.RLock()
		raw := append([]string(nil), globalBlocker.lastRaw...)
		prot := append([]string(nil), globalBlocker.lastProt...)
		act := globalBlocker.lastAction
		globalBlocker.mu.RUnlock()
		if act == "" {
			act = "drop"
		}
		applyBlocklistWithActionLocked(raw, prot, act)
	}()
}

// ApplyBlocklistWithAction 更新内存封禁表并按指定动作（drop / reject / tarpit）原子同步内核防火墙（含受保护节点机/解锁机硬放行集合）。
func ApplyBlocklistWithAction(rawEntries []string, protectedRaw []string, action string) {
	globalBlocker.applyMu.Lock()
	defer globalBlocker.applyMu.Unlock()
	applyBlocklistWithActionLocked(rawEntries, protectedRaw, action)
}

func applyBlocklistWithActionLocked(rawEntries []string, protectedRaw []string, action string) {
	act := normalizeBlockAction(action)
	mergedProtected := append([]string(nil), protectedRaw...)
	for _, a := range localDnsUnlockIPs() {
		mergedProtected = append(mergedProtected, a.String())
	}
	SetLocalGuardProtected(mergedProtected)

	protList := buildProtectedSet(mergedProtected)
	protMap := make(map[netip.Addr]struct{}, len(protList))
	var allowV4, allowV6 []string
	for _, pa := range protList {
		pa = pa.Unmap()
		if !pa.IsValid() {
			continue
		}
		protMap[pa] = struct{}{}
		if !IsPublicIP(pa.String()) {
			continue
		}
		if pa.Is4() {
			allowV4 = append(allowV4, pa.String())
		} else if pa.Is6() {
			allowV6 = append(allowV6, pa.String())
		}
	}
	sort.Strings(allowV4)
	sort.Strings(allowV6)

	merged := make([]string, 0, len(rawEntries)+64)
	merged = append(merged, rawEntries...)
	merged = append(merged, ActiveLocalDrops()...)
	addrs, prefixes, v4Elems, v6Elems := SanitizeBlocklist(merged, mergedProtected)

	h := sha256.New()
	h.Write([]byte(act))
	h.Write([]byte{'|'})
	for _, s := range v4Elems {
		h.Write([]byte(s))
		h.Write([]byte{';'})
	}
	h.Write([]byte{'|'})
	for _, s := range v6Elems {
		h.Write([]byte(s))
		h.Write([]byte{';'})
	}
	h.Write([]byte{'|'})
	for _, s := range allowV4 {
		h.Write([]byte(s))
		h.Write([]byte{';'})
	}
	h.Write([]byte{'|'})
	for _, s := range allowV6 {
		h.Write([]byte(s))
		h.Write([]byte{';'})
	}
	digest := hex.EncodeToString(h.Sum(nil))

	globalBlocker.mu.Lock()
	globalBlocker.addrs = addrs
	globalBlocker.protected = protMap
	globalBlocker.prefixes = prefixes
	globalBlocker.lastRaw = append([]string(nil), rawEntries...)
	globalBlocker.lastProt = append([]string(nil), protectedRaw...)
	changed := globalBlocker.lastHash != digest
	actionChanged := globalBlocker.lastAction != "" && globalBlocker.lastAction != act
	wasConfigured := globalBlocker.fwConfigured
	globalBlocker.lastHash = digest
	globalBlocker.lastAction = act
	globalBlocker.mu.Unlock()

	if !changed {
		return
	}
	if runtime.GOOS != "linux" {
		return
	}
	if len(v4Elems) == 0 && len(v6Elems) == 0 && !wasConfigured {
		return
	}

	globalBlocker.fwSyncMu.Lock()
	defer globalBlocker.fwSyncMu.Unlock()
	globalBlocker.mu.RLock()
	isLatest := globalBlocker.lastHash == digest
	globalBlocker.mu.RUnlock()
	if !isLatest {
		return
	}
	backend, err := syncLinuxKernelFirewall(v4Elems, v6Elems, allowV4, allowV6, act, actionChanged)
	if err != nil {
		log.WithField("err", err).Debug("NodeGuard 内核防火墙同步降级为内存模式")
		return
	}
	globalBlocker.mu.Lock()
	globalBlocker.fwConfigured = true
	globalBlocker.fwBackend = backend
	globalBlocker.mu.Unlock()
	log.Infof("NodeGuard 节点机联防黑名单已同步（引擎 %s / 动作 %s）：IPv4 %d 条，IPv6 %d 条，保护放行 %d/%d 条", backend, act, len(v4Elems), len(v6Elems), len(allowV4), len(allowV6))
}

func syncLinuxKernelFirewall(v4Elems, v6Elems, allowV4, allowV6 []string, action string, actionChanged bool) (string, error) {
	var nftErr error
	if err := syncLinuxNftFirewall(v4Elems, v6Elems, allowV4, allowV6, action, actionChanged); err == nil {
		return "nft", nil
	} else {
		nftErr = err
	}
	if err := syncLinuxIpsetFirewall(v4Elems, v6Elems, allowV4, allowV6, action, actionChanged); err == nil {
		return "ipset", nil
	} else {
		return "", fmt.Errorf("nft(%v); ipset(%v)", nftErr, err)
	}
}

// GetFirewallStatus 采样本机防火墙引擎、生效规则数及累计丢包统计。
func GetFirewallStatus() FirewallStatus {
	globalBlocker.mu.RLock()
	rules := len(globalBlocker.addrs) + len(globalBlocker.prefixes)
	fwOn := globalBlocker.fwConfigured
	backend := globalBlocker.fwBackend
	globalBlocker.mu.RUnlock()

	memDrops := globalBlocker.memDrops.Load()
	st := FirewallStatus{
		Backend:        "off",
		RulesCount:     rules,
		DroppedPackets: memDrops,
	}
	if fwOn {
		if backend == "" {
			backend = "ipset"
		}
		st.Backend = backend
		if runtime.GOOS == "linux" {
			switch backend {
			case "nft":
				pkts, bytesCnt := readNftChainDrops()
				st.DroppedPackets = memDrops + pkts
				st.DroppedBytes = bytesCnt
			default:
				p4, b4 := readIptChainDrops("iptables")
				p6, b6 := readIptChainDrops("ip6tables")
				st.DroppedPackets = memDrops + p4 + p6
				st.DroppedBytes = b4 + b6
			}
		}
	} else if rules > 0 {
		st.Backend = "memory"
	}
	return st
}

// BuildNftFlushAndFillScript 构造单事务原子刷新 nftables 保护放行集合与封禁集合的脚本（保留链和 counter 计数不清零）。
func BuildNftFlushAndFillScript(v4Elems, v6Elems, allowV4, allowV6 []string) string {
	v4IPs, v4Nets := SplitDisjointElements(v4Elems)
	v6IPs, v6Nets := SplitDisjointElements(v6Elems)

	var sb strings.Builder
	writeSet := func(setName string, items []string) {
		fmt.Fprintf(&sb, "flush set inet %s %s\n", nftTableName, setName)
		const chunkSize = 256
		for i := 0; i < len(items); i += chunkSize {
			end := i + chunkSize
			if end > len(items) {
				end = len(items)
			}
			fmt.Fprintf(&sb, "add element inet %s %s { %s }\n", nftTableName, setName, strings.Join(items[i:end], ", "))
		}
	}
	writeSet(nftSetAllowV4, allowV4)
	writeSet(nftSetAllowV6, allowV6)
	writeSet(nftSetV4IP, v4IPs)
	writeSet(nftSetV4Net, v4Nets)
	writeSet(nftSetV6IP, v6IPs)
	writeSet(nftSetV6Net, v6Nets)
	return sb.String()
}

func runNftScript(nftBin, script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nftBin, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%v (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func ensureNftTableAndChain(nftBin string, action string, forceRebuild bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, nftBin, "list", "table", "inet", nftTableName).CombinedOutput()
	wantVerdict := "drop"
	if action == "reject" {
		wantVerdict = "reject"
	}
	if err == nil {
		text := string(out)
		hasCtEstablished := strings.Contains(text, "ct state") && strings.Contains(text, "established") && strings.Contains(text, "related")
		if !forceRebuild &&
			strings.Contains(text, nftSetAllowV4) &&
			strings.Contains(text, nftSetAllowV6) &&
			strings.Contains(text, "@"+nftSetAllowV4) &&
			strings.Contains(text, "@"+nftSetAllowV6) &&
			strings.Contains(text, nftSetV4IP) &&
			strings.Contains(text, nftSetV4Net) &&
			strings.Contains(text, nftSetV6IP) &&
			strings.Contains(text, nftSetV6Net) &&
			strings.Contains(text, "chain "+nftChainName) &&
			hasCtEstablished &&
			strings.Contains(text, "@"+nftSetV4IP) &&
			strings.Contains(text, "counter "+wantVerdict) &&
			strings.Contains(text, BlockLogPrefix) {
			return nil
		}
		_ = exec.Command(nftBin, "delete", "table", "inet", nftTableName).Run()
	}

	buildInitScript := func(withLog bool) string {
		var ruleLines strings.Builder
		writeMatchRules := func(addrExpr, setName string) {
			if withLog {
				fmt.Fprintf(&ruleLines, "add rule inet %s %s %s @%s limit rate 3/second burst 6 packets log prefix \"%s\"\n", nftTableName, nftChainName, addrExpr, setName, BlockLogPrefix)
			}
			if action == "reject" {
				fmt.Fprintf(&ruleLines, "add rule inet %s %s %s @%s meta l4proto tcp counter reject with tcp reset\n", nftTableName, nftChainName, addrExpr, setName)
				fmt.Fprintf(&ruleLines, "add rule inet %s %s %s @%s counter reject\n", nftTableName, nftChainName, addrExpr, setName)
			} else {
				fmt.Fprintf(&ruleLines, "add rule inet %s %s %s @%s counter drop\n", nftTableName, nftChainName, addrExpr, setName)
			}
		}
		writeMatchRules("ip saddr", nftSetV4IP)
		writeMatchRules("ip saddr", nftSetV4Net)
		writeMatchRules("ip6 saddr", nftSetV6IP)
		writeMatchRules("ip6 saddr", nftSetV6Net)

		return fmt.Sprintf(`add table inet %s
add set inet %s %s { type ipv4_addr; }
add set inet %s %s { type ipv6_addr; }
add set inet %s %s { type ipv4_addr; }
add set inet %s %s { type ipv4_addr; flags interval; }
add set inet %s %s { type ipv6_addr; }
add set inet %s %s { type ipv6_addr; flags interval; }
add chain inet %s %s { type filter hook input priority -10; policy accept; }
add rule inet %s %s ct state established,related return
add rule inet %s %s iifname "lo" return
add rule inet %s %s tcp dport 22 return
add rule inet %s %s ip saddr @%s return
add rule inet %s %s ip6 saddr @%s return
%s`,
			nftTableName,
			nftTableName, nftSetAllowV4,
			nftTableName, nftSetAllowV6,
			nftTableName, nftSetV4IP,
			nftTableName, nftSetV4Net,
			nftTableName, nftSetV6IP,
			nftTableName, nftSetV6Net,
			nftTableName, nftChainName,
			nftTableName, nftChainName,
			nftTableName, nftChainName,
			nftTableName, nftChainName,
			nftTableName, nftChainName, nftSetAllowV4,
			nftTableName, nftChainName, nftSetAllowV6,
			ruleLines.String(),
		)
	}

	if err := runNftScript(nftBin, buildInitScript(true)); err != nil {
		// 极少数容器/精简内核未编译 nft_log 时自动回退到纯拦截规则，保证防火墙拒连永不失效
		_ = exec.Command(nftBin, "delete", "table", "inet", nftTableName).Run()
		if err2 := runNftScript(nftBin, buildInitScript(false)); err2 != nil {
			return fmt.Errorf("nft init table: %w (withLog: %v)", err2, err)
		}
	}
	return nil
}

func syncLinuxNftFirewall(v4Elems, v6Elems, allowV4, allowV6 []string, action string, forceRebuild bool) error {
	nftBin, err := exec.LookPath("nft")
	if err != nil || nftBin == "" {
		return fmt.Errorf("nft not found")
	}
	if err := ensureNftTableAndChain(nftBin, action, forceRebuild); err != nil {
		return err
	}
	script := BuildNftFlushAndFillScript(v4Elems, v6Elems, allowV4, allowV6)
	if err := runNftScript(nftBin, script); err != nil {
		return fmt.Errorf("nft update sets: %w", err)
	}
	return nil
}

// ParseNftChainDrops 解析 `nft list chain inet xc_nodeguard input` 输出中的 counter packets/bytes drop/reject 统计。
func ParseNftChainDrops(output string) (uint64, uint64) {
	var pkts, bytesCnt uint64
	for _, line := range strings.Split(output, "\n") {
		if (!strings.Contains(line, "drop") && !strings.Contains(line, "reject")) || !strings.Contains(line, "counter") {
			continue
		}
		fields := strings.Fields(line)
		for i := 0; i+4 < len(fields); i++ {
			if fields[i] == "counter" && fields[i+1] == "packets" && fields[i+3] == "bytes" {
				if p, err := strconv.ParseUint(fields[i+2], 10, 64); err == nil {
					pkts += p
				}
				if b, err := strconv.ParseUint(fields[i+4], 10, 64); err == nil {
					bytesCnt += b
				}
				break
			}
		}
	}
	return pkts, bytesCnt
}

func readNftChainDrops() (uint64, uint64) {
	nftBin, err := exec.LookPath("nft")
	if err != nil || nftBin == "" {
		return 0, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, nftBin, "list", "chain", "inet", nftTableName, nftChainName).Output()
	if err != nil {
		return 0, 0
	}
	return ParseNftChainDrops(string(out))
}

func readIptChainDrops(binName string) (uint64, uint64) {
	bin, err := exec.LookPath(binName)
	if err != nil || bin == "" {
		return 0, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-L", iptChain, "-nvx").Output()
	if err != nil {
		return 0, 0
	}
	var pkts, bytesCnt uint64
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[2] != "DROP" && fields[2] != "REJECT" && fields[2] != "TARPIT" {
			continue
		}
		if p, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
			pkts += p
		}
		if b, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
			bytesCnt += b
		}
	}
	return pkts, bytesCnt
}

// FlushBlocklist 退出或停用时清空内核防火墙规则，确保节点机不残留拦截规则。
func FlushBlocklist() {
	globalBlocker.applyMu.Lock()
	defer globalBlocker.applyMu.Unlock()
	globalBlocker.mu.Lock()
	globalBlocker.addrs = make(map[netip.Addr]struct{})
	globalBlocker.protected = make(map[netip.Addr]struct{})
	globalBlocker.prefixes = nil
	globalBlocker.lastRaw = nil
	globalBlocker.lastProt = nil
	wasConfigured := globalBlocker.fwConfigured
	backend := globalBlocker.fwBackend
	globalBlocker.lastHash = ""
	globalBlocker.fwConfigured = false
	globalBlocker.fwBackend = ""
	globalBlocker.mu.Unlock()

	if runtime.GOOS != "linux" || !wasConfigured {
		return
	}
	if backend == "nft" {
		if nftBin, err := exec.LookPath("nft"); err == nil && nftBin != "" {
			_ = exec.Command(nftBin, "delete", "table", "inet", nftTableName).Run()
		}
		return
	}
	if ipsetPath, err := exec.LookPath("ipset"); err == nil && ipsetPath != "" {
		_ = exec.Command(ipsetPath, "flush", ipsetV4Name).Run()
		_ = exec.Command(ipsetPath, "flush", ipsetV6Name).Run()
	}
}

func syncLinuxIpsetFirewall(v4Elems, v6Elems, allowV4, allowV6 []string, action string, forceRebuild bool) error {
	ipsetBin, err := exec.LookPath("ipset")
	if err != nil || ipsetBin == "" {
		return fmt.Errorf("ipset not found")
	}
	iptBin, err := exec.LookPath("iptables")
	if err != nil || iptBin == "" {
		return fmt.Errorf("iptables not found")
	}

	if err := atomicUpdateIpset(ipsetBin, ipsetAllowV4Name, "inet", allowV4); err != nil {
		return err
	}
	if err := atomicUpdateIpset(ipsetBin, ipsetV4Name, "inet", v4Elems); err != nil {
		return err
	}
	if err := ensureIptChain(iptBin, ipsetV4Name, ipsetAllowV4Name, action, forceRebuild); err != nil {
		return err
	}

	if ip6tBin, err := exec.LookPath("ip6tables"); err == nil && ip6tBin != "" {
		_ = atomicUpdateIpset(ipsetBin, ipsetAllowV6Name, "inet6", allowV6)
		if err := atomicUpdateIpset(ipsetBin, ipsetV6Name, "inet6", v6Elems); err == nil {
			_ = ensureIptChain(ip6tBin, ipsetV6Name, ipsetAllowV6Name, action, forceRebuild)
		}
	}
	return nil
}

func atomicUpdateIpset(ipsetBin, setName, family string, elems []string) error {
	tmpName := setName + "_tmp"
	var sb strings.Builder
	fmt.Fprintf(&sb, "create %s hash:net family %s maxelem 65536 -exist\n", setName, family)
	fmt.Fprintf(&sb, "create %s hash:net family %s maxelem 65536 -exist\n", tmpName, family)
	fmt.Fprintf(&sb, "flush %s\n", tmpName)
	for _, e := range elems {
		fmt.Fprintf(&sb, "add %s %s -exist\n", tmpName, e)
	}
	fmt.Fprintf(&sb, "swap %s %s\n", tmpName, setName)
	fmt.Fprintf(&sb, "destroy %s\n", tmpName)

	cmd := exec.Command(ipsetBin, "restore")
	cmd.Stdin = strings.NewReader(sb.String())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ipset restore %s: %v (%s)", setName, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func ensureIptChain(iptBin, setName, allowSetName, action string, forceRebuild bool) error {
	_ = exec.Command(iptBin, "-N", iptChain).Run()
	if forceRebuild {
		_ = exec.Command(iptBin, "-F", iptChain).Run()
	}
	if allowSetName != "" && exec.Command(iptBin, "-C", iptChain, "-m", "set", "--match-set", allowSetName, "src", "-j", "RETURN").Run() != nil {
		_ = exec.Command(iptBin, "-I", iptChain, "1", "-m", "set", "--match-set", allowSetName, "src", "-j", "RETURN").Run()
	}
	if exec.Command(iptBin, "-C", iptChain, "-p", "tcp", "--dport", "22", "-j", "RETURN").Run() != nil {
		_ = exec.Command(iptBin, "-I", iptChain, "1", "-p", "tcp", "--dport", "22", "-j", "RETURN").Run()
	}
	// 强制放行所有由本机主动发起的合法出站连接回包（DNS解锁机/Google/CF/外部API回包永不误杀）
	if exec.Command(iptBin, "-C", iptChain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN").Run() != nil {
		if exec.Command(iptBin, "-I", iptChain, "1", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN").Run() != nil {
			if exec.Command(iptBin, "-C", iptChain, "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "RETURN").Run() != nil {
				_ = exec.Command(iptBin, "-I", iptChain, "1", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "RETURN").Run()
			}
		}
	}
	target := "DROP"
	if action == "reject" {
		target = "REJECT"
	} else if action == "tarpit" && strings.HasSuffix(iptBin, "iptables") {
		if exec.Command(iptBin, "-C", iptChain, "-p", "tcp", "-m", "set", "--match-set", setName, "src", "-j", "TARPIT").Run() == nil ||
			exec.Command(iptBin, "-A", iptChain, "-p", "tcp", "-m", "set", "--match-set", setName, "src", "-j", "TARPIT").Run() == nil {
			// TARPIT active for TCP; still drop non-TCP below
		}
	}
	if exec.Command(iptBin, "-C", iptChain, "-m", "set", "--match-set", setName, "src", "-m", "limit", "--limit", "3/sec", "--limit-burst", "6", "-j", "LOG", "--log-prefix", BlockLogPrefix).Run() != nil {
		_ = exec.Command(iptBin, "-A", iptChain, "-m", "set", "--match-set", setName, "src", "-m", "limit", "--limit", "3/sec", "--limit-burst", "6", "-j", "LOG", "--log-prefix", BlockLogPrefix).Run()
	}
	if exec.Command(iptBin, "-C", iptChain, "-m", "set", "--match-set", setName, "src", "-j", target).Run() != nil {
		if out, err := exec.Command(iptBin, "-A", iptChain, "-m", "set", "--match-set", setName, "src", "-j", target).CombinedOutput(); err != nil {
			return fmt.Errorf("%s append %s: %v (%s)", iptBin, target, err, strings.TrimSpace(string(out)))
		}
	}
	if exec.Command(iptBin, "-C", "INPUT", "-j", iptChain).Run() != nil {
		if out, err := exec.Command(iptBin, "-I", "INPUT", "1", "-j", iptChain).CombinedOutput(); err != nil {
			return fmt.Errorf("%s hook INPUT: %v (%s)", iptBin, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
