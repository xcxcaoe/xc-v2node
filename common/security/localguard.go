package security

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	localDropTTL            = 30 * time.Minute
	localPoisonedDropTTL    = 15 * time.Minute
	localNodeGuardDropTTL   = 10 * time.Minute
	localAuthGraceTTL       = 15 * time.Minute
	localFailWindow         = 30 * time.Second
	localFailThreshold      = 25
	maxLocalDropEntries     = 1024
	maxLocalTrackedFailIPs  = 4096
)

type failWindowEntry struct {
	count   int
	resetAt time.Time
}

type localGuardState struct {
	mu           sync.RWMutex
	drops        map[netip.Addr]time.Time
	authorized   map[netip.Addr]time.Time
	fails        map[netip.Addr]*failWindowEntry
	excluded     map[netip.Addr]struct{}
	localIfaces  map[netip.Addr]struct{}
}

var globalLocalGuard = newLocalGuardState()

func newLocalGuardState() *localGuardState {
	st := &localGuardState{
		drops:       make(map[netip.Addr]time.Time),
		authorized:  make(map[netip.Addr]time.Time),
		fails:       make(map[netip.Addr]*failWindowEntry),
		excluded:    make(map[netip.Addr]struct{}),
		localIfaces: make(map[netip.Addr]struct{}),
	}
	for _, a := range localInterfaceIPs() {
		st.localIfaces[a.Unmap()] = struct{}{}
	}
	return st
}

// SetLocalGuardProtected 同步面板受保护/白名单 IP，防止本机动态黑洞误伤自有入口或管理员。
func SetLocalGuardProtected(protectedRaw []string) {
	globalLocalGuard.mu.Lock()
	defer globalLocalGuard.mu.Unlock()
	next := make(map[netip.Addr]struct{}, len(protectedRaw))
	for _, raw := range protectedRaw {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if a, err := netip.ParseAddr(raw); err == nil {
			a = a.Unmap()
			next[a] = struct{}{}
			delete(globalLocalGuard.drops, a)
		}
	}
	globalLocalGuard.excluded = next
}

// MarkAuthorizedIP 标记近期通过合法认证的正常活跃用户 IP（15 分钟豁免本机临时黑洞，零误伤）。
func MarkAuthorizedIP(raw string) {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return
	}
	a = a.Unmap()
	now := time.Now()
	globalLocalGuard.mu.Lock()
	defer globalLocalGuard.mu.Unlock()
	if len(globalLocalGuard.authorized) >= maxLocalTrackedFailIPs {
		for k, exp := range globalLocalGuard.authorized {
			if now.After(exp) {
				delete(globalLocalGuard.authorized, k)
			}
		}
	}
	globalLocalGuard.authorized[a] = now.Add(localAuthGraceTTL)
	delete(globalLocalGuard.fails, a)
}

// IsLocallyDropped 判断 IP 是否处于本机毫秒级动态黑洞期内。
func IsLocallyDropped(a netip.Addr) bool {
	a = a.Unmap()
	now := time.Now()
	globalLocalGuard.mu.RLock()
	exp, ok := globalLocalGuard.drops[a]
	globalLocalGuard.mu.RUnlock()
	if !ok {
		return false
	}
	if now.After(exp) {
		globalLocalGuard.mu.Lock()
		if cur, exists := globalLocalGuard.drops[a]; exists && now.After(cur) {
			delete(globalLocalGuard.drops, a)
		}
		globalLocalGuard.mu.Unlock()
		return false
	}
	return true
}

// RecordLocalThreat 记录本机探测威胁；触发阈值时毫秒级拉入 30 分钟动态黑洞，返回是否新晋封禁。
func RecordLocalThreat(raw string, source string) bool {
	ipStr := strings.TrimSpace(raw)
	if !IsPublicIP(ipStr) {
		return false
	}
	a, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	// 零窗口期保护：本机自动发现的 DNS/Glass Prism 解锁机 IP 绝不进入本机动态黑洞
	for _, da := range localDnsUnlockIPs() {
		if da.Unmap() == a {
			return false
		}
	}
	now := time.Now()

	dropDur := localDropTTL
	if source == "poisoned_uuid" {
		dropDur = localPoisonedDropTTL
	} else if source != "honeypot" {
		dropDur = localNodeGuardDropTTL
	}

	globalLocalGuard.mu.Lock()
	if _, ok := globalLocalGuard.localIfaces[a]; ok {
		globalLocalGuard.mu.Unlock()
		return false
	}
	if _, ok := globalLocalGuard.excluded[a]; ok {
		globalLocalGuard.mu.Unlock()
		return false
	}
	if authExp, ok := globalLocalGuard.authorized[a]; ok && now.Before(authExp) {
		globalLocalGuard.mu.Unlock()
		return false
	}
	if curExp, ok := globalLocalGuard.drops[a]; ok && now.Before(curExp) {
		globalLocalGuard.drops[a] = now.Add(dropDur)
		globalLocalGuard.mu.Unlock()
		return false
	}

	shouldDrop := false
	if source == "honeypot" || source == "poisoned_uuid" {
		shouldDrop = true
	} else {
		if len(globalLocalGuard.fails) >= maxLocalTrackedFailIPs {
			for k, fe := range globalLocalGuard.fails {
				if now.After(fe.resetAt) {
					delete(globalLocalGuard.fails, k)
				}
			}
		}
		fe, ok := globalLocalGuard.fails[a]
		if !ok || now.After(fe.resetAt) {
			fe = &failWindowEntry{count: 1, resetAt: now.Add(localFailWindow)}
			globalLocalGuard.fails[a] = fe
		} else {
			fe.count++
		}
		if fe.count >= localFailThreshold {
			shouldDrop = true
			delete(globalLocalGuard.fails, a)
		}
	}

	if !shouldDrop {
		globalLocalGuard.mu.Unlock()
		return false
	}

	if len(globalLocalGuard.drops) >= maxLocalDropEntries {
		var oldestAddr netip.Addr
		var oldestTime time.Time
		first := true
		for k, exp := range globalLocalGuard.drops {
			if now.After(exp) {
				delete(globalLocalGuard.drops, k)
				continue
			}
			if first || exp.Before(oldestTime) {
				oldestAddr = k
				oldestTime = exp
				first = false
			}
		}
		if len(globalLocalGuard.drops) >= maxLocalDropEntries && !first {
			delete(globalLocalGuard.drops, oldestAddr)
		}
	}
	globalLocalGuard.drops[a] = now.Add(dropDur)
	globalLocalGuard.mu.Unlock()

	TriggerLocalBlockSync()
	return true
}

// ActiveLocalDrops 导出当前全部未过期的本机动态黑洞 IP（供内核防火墙热合并）。
func ActiveLocalDrops() []string {
	now := time.Now()
	globalLocalGuard.mu.Lock()
	defer globalLocalGuard.mu.Unlock()
	if len(globalLocalGuard.drops) == 0 {
		return nil
	}
	out := make([]string, 0, len(globalLocalGuard.drops))
	for a, exp := range globalLocalGuard.drops {
		if now.After(exp) {
			delete(globalLocalGuard.drops, a)
			continue
		}
		out = append(out, a.String())
	}
	return out
}

// ResetLocalGuard 仅供单元测试清空本机动态黑洞状态。
func ResetLocalGuard() {
	globalLocalGuard.mu.Lock()
	defer globalLocalGuard.mu.Unlock()
	globalLocalGuard.drops = make(map[netip.Addr]time.Time)
	globalLocalGuard.authorized = make(map[netip.Addr]time.Time)
	globalLocalGuard.fails = make(map[netip.Addr]*failWindowEntry)
	globalLocalGuard.excluded = make(map[netip.Addr]struct{})
}
