package security

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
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
	ipsetV4Name = "xc_ng_v4"
	ipsetV6Name = "xc_ng_v6"
	iptChain    = "XC_NODEGUARD"
	maxBlockElems = 4096
)

type blocklistState struct {
	mu           sync.RWMutex
	addrs        map[netip.Addr]struct{}
	prefixes     []netip.Prefix
	lastHash     string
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
	addrs: make(map[netip.Addr]struct{}),
}

// IsBlockedIP 快速判断单个 IP 是否处于面板联防封禁名单内（内存零锁争用读）。
func IsBlockedIP(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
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
			// 严防误封过宽网段（IPv4 最宽 /16，IPv6 最宽 /32）
			if addr.Is4() && p.Bits() < 16 {
				continue
			}
			if addr.Is6() && p.Bits() < 32 {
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

// ApplyBlocklist 更新内存封禁表，并在 Linux 上原子同步至独立 ipset/iptables 子链 XC_NODEGUARD。
func ApplyBlocklist(rawEntries []string, protectedRaw []string) {
	addrs, prefixes, v4Elems, v6Elems := SanitizeBlocklist(rawEntries, protectedRaw)

	h := sha256.New()
	for _, s := range v4Elems {
		h.Write([]byte(s))
		h.Write([]byte{';'})
	}
	h.Write([]byte{'|'})
	for _, s := range v6Elems {
		h.Write([]byte(s))
		h.Write([]byte{';'})
	}
	digest := hex.EncodeToString(h.Sum(nil))

	globalBlocker.mu.Lock()
	globalBlocker.addrs = addrs
	globalBlocker.prefixes = prefixes
	changed := globalBlocker.lastHash != digest
	wasConfigured := globalBlocker.fwConfigured
	globalBlocker.lastHash = digest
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
	if err := syncLinuxIpsetFirewall(v4Elems, v6Elems); err != nil {
		log.WithField("err", err).Debug("NodeGuard 内核 ipset 防火墙同步降级为内存模式")
		return
	}
	globalBlocker.mu.Lock()
	globalBlocker.fwConfigured = true
	globalBlocker.mu.Unlock()
	log.Infof("NodeGuard 节点机联防黑名单已同步：IPv4 %d 条，IPv6 %d 条", len(v4Elems), len(v6Elems))
}

// GetFirewallStatus 采样本机防火墙引擎、生效规则数及累计丢包统计。
func GetFirewallStatus() FirewallStatus {
	globalBlocker.mu.RLock()
	rules := len(globalBlocker.addrs) + len(globalBlocker.prefixes)
	fwOn := globalBlocker.fwConfigured
	globalBlocker.mu.RUnlock()

	memDrops := globalBlocker.memDrops.Load()
	st := FirewallStatus{
		Backend:        "off",
		RulesCount:     rules,
		DroppedPackets: memDrops,
	}
	if fwOn {
		st.Backend = "ipset"
		if runtime.GOOS == "linux" {
			p4, b4 := readIptChainDrops("iptables")
			p6, b6 := readIptChainDrops("ip6tables")
			st.DroppedPackets = memDrops + p4 + p6
			st.DroppedBytes = b4 + b6
		}
	} else if rules > 0 {
		st.Backend = "memory"
	}
	return st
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
		if fields[2] != "DROP" {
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

// FlushBlocklist 退出或停用时清空 ipset 规则，确保节点机不残留拦截规则。
func FlushBlocklist() {
	globalBlocker.mu.Lock()
	globalBlocker.addrs = make(map[netip.Addr]struct{})
	globalBlocker.prefixes = nil
	wasConfigured := globalBlocker.fwConfigured
	globalBlocker.lastHash = ""
	globalBlocker.mu.Unlock()

	if runtime.GOOS != "linux" || !wasConfigured {
		return
	}
	if ipsetPath, err := exec.LookPath("ipset"); err == nil && ipsetPath != "" {
		_ = exec.Command(ipsetPath, "flush", ipsetV4Name).Run()
		_ = exec.Command(ipsetPath, "flush", ipsetV6Name).Run()
	}
}

func syncLinuxIpsetFirewall(v4Elems, v6Elems []string) error {
	ipsetBin, err := exec.LookPath("ipset")
	if err != nil || ipsetBin == "" {
		return fmt.Errorf("ipset not found")
	}
	iptBin, err := exec.LookPath("iptables")
	if err != nil || iptBin == "" {
		return fmt.Errorf("iptables not found")
	}

	if err := atomicUpdateIpset(ipsetBin, ipsetV4Name, "inet", v4Elems); err != nil {
		return err
	}
	if err := ensureIptChain(iptBin, ipsetV4Name); err != nil {
		return err
	}

	if ip6tBin, err := exec.LookPath("ip6tables"); err == nil && ip6tBin != "" {
		if err := atomicUpdateIpset(ipsetBin, ipsetV6Name, "inet6", v6Elems); err == nil {
			_ = ensureIptChain(ip6tBin, ipsetV6Name)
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

func ensureIptChain(iptBin, setName string) error {
	// 1. Create dedicated chain idempotently
	_ = exec.Command(iptBin, "-N", iptChain).Run()
	// 2. Always allow SSH port 22 inside XC_NODEGUARD as anti-lockout guard
	if exec.Command(iptBin, "-C", iptChain, "-p", "tcp", "--dport", "22", "-j", "RETURN").Run() != nil {
		_ = exec.Command(iptBin, "-I", iptChain, "1", "-p", "tcp", "--dport", "22", "-j", "RETURN").Run()
	}
	// 3. Match ipset src -> DROP
	if exec.Command(iptBin, "-C", iptChain, "-m", "set", "--match-set", setName, "src", "-j", "DROP").Run() != nil {
		if out, err := exec.Command(iptBin, "-A", iptChain, "-m", "set", "--match-set", setName, "src", "-j", "DROP").CombinedOutput(); err != nil {
			return fmt.Errorf("%s append drop: %v (%s)", iptBin, err, strings.TrimSpace(string(out)))
		}
	}
	// 4. Jump from INPUT to XC_NODEGUARD once at top
	if exec.Command(iptBin, "-C", "INPUT", "-j", iptChain).Run() != nil {
		if out, err := exec.Command(iptBin, "-I", "INPUT", "1", "-j", iptChain).CombinedOutput(); err != nil {
			return fmt.Errorf("%s hook INPUT: %v (%s)", iptBin, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
