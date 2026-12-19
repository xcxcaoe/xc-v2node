package security

import (
	"net/netip"
	"testing"
)

func TestLocalGuardHoneypotImmediateDropAndExemptions(t *testing.T) {
	ResetLocalGuard()
	defer ResetLocalGuard()

	// 受保护 IP 绝对豁免
	SetLocalGuardProtected([]string{"23.80.88.6"})
	if RecordLocalThreat("23.80.88.6", "honeypot") {
		t.Fatalf("protected IP must never be dropped")
	}
	if IsLocallyDropped(netip.MustParseAddr("23.80.88.6")) {
		t.Fatalf("protected IP leaked into local drops")
	}

	// 内网 / 回环 IP 绝对豁免
	if RecordLocalThreat("127.0.0.1", "honeypot") || RecordLocalThreat("10.0.0.5", "honeypot") {
		t.Fatalf("private/loopback IP must never be dropped")
	}

	// 近期通过合法认证的正常活跃用户 IP 15 分钟豁免（零误伤）
	MarkAuthorizedIP("114.114.114.114")
	if RecordLocalThreat("114.114.114.114", "honeypot") {
		t.Fatalf("recently authorized user IP must be exempted from local drop")
	}
	for i := 0; i < 12; i++ {
		if RecordLocalThreat("114.114.114.114", "nodeguard") {
			t.Fatalf("recently authorized user IP must be exempted from nodeguard local drop")
		}
	}

	// 未知公网扫描器撞击 TCP 蜜罐诱饵端口 -> 立即 1 次毫秒级拉黑
	if !RecordLocalThreat("43.132.208.193", "honeypot") {
		t.Fatalf("honeypot probe from unknown public IP should immediately trigger local drop")
	}
	if !IsLocallyDropped(netip.MustParseAddr("43.132.208.193")) {
		t.Fatalf("43.132.208.193 should be locally dropped")
	}
	if !IsBlockedIP("43.132.208.193") {
		t.Fatalf("IsBlockedIP should honor local guard drops immediately")
	}
	drops := ActiveLocalDrops()
	found := false
	for _, d := range drops {
		if d == "43.132.208.193" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected 43.132.208.193 in ActiveLocalDrops, got %v", drops)
	}
}

func TestLocalGuardNodeGuardThresholdTriggersAtEight(t *testing.T) {
	ResetLocalGuard()
	defer ResetLocalGuard()

	attacker := "167.94.146.42"
	for i := 1; i < localFailThreshold; i++ {
		if RecordLocalThreat(attacker, "nodeguard") {
			t.Fatalf("should not trigger local drop before %d hits (triggered at %d)", localFailThreshold, i)
		}
		if IsLocallyDropped(netip.MustParseAddr(attacker)) {
			t.Fatalf("should not be dropped at hit %d", i)
		}
	}
	// 第 8 次触发本地黑洞
	if !RecordLocalThreat(attacker, "nodeguard") {
		t.Fatalf("expected hit #%d to trigger local drop", localFailThreshold)
	}
	if !IsLocallyDropped(netip.MustParseAddr(attacker)) {
		t.Fatalf("attacker should be dropped after %d failed handshakes", localFailThreshold)
	}
}

func TestSanitizeBlocklistAllowsBGPShortPrefixesAndBlocksTooBroad(t *testing.T) {
	raw := []string{
		"43.132.128.0/17",
		"103.21.244.0/12", // >= /10 允许放行，对齐面板主动防御库 BGP 展开
		"45.0.0.0/10",     // 边界 /10 允许
		"45.0.0.0/9",      // < /10 仍拦截，防止误封全网
		"2606:4700::/24",  // IPv6 /24 允许
		"2606::/20",       // IPv6 < /24 拦截
	}
	_, _, v4, v6 := SanitizeBlocklist(raw, []string{"23.80.88.6"})
	if len(v4) != 3 {
		t.Fatalf("expected 3 allowed v4 prefixes (/17, /12, /10), got %v", v4)
	}
	if len(v6) != 1 || v6[0] != "2606:4700::/24" {
		t.Fatalf("expected only /24 v6 prefix allowed, got %v", v6)
	}
}

func TestBlockEventMonitorAggregatesMultiPortScanSameIPProto(t *testing.T) {
	m := &BlockEventMonitor{events: make(map[string]*BlockLogEvent)}
	m.Record("43.132.208.193", "TCP", 52472, 1000)
	m.Record("43.132.208.193", "TCP", 35794, 1005)
	m.Record("43.132.208.193", "TCP", 50746, 1010)
	m.Record("43.132.208.193", "UDP", 23221, 1012)

	got := m.Drain()
	if len(got) != 2 {
		t.Fatalf("expected multi-port TCP scan aggregated to 1 row + 1 UDP row = 2, got %d (%+v)", len(got), got)
	}
	for _, ev := range got {
		if ev.Proto == "TCP" {
			if ev.Count != 3 || ev.DstPort != 52472 || ev.FirstTs != 1000 || ev.LastTs != 1010 {
				t.Fatalf("unexpected TCP multi-port agg: %+v", ev)
			}
		}
	}
}

func TestExtractPublicIPsFromTextSkipsPrivateAndNetworkPlaceholders(t *testing.T) {
	sample := `
nameserver 127.0.0.1
server=/netflix.com/185.151.146.196
{"address":"104.234.0.254","backup":"154.16.183.41","lan":"192.168.1.10","net":"192.133.76.0"}
`
	ips := ExtractPublicIPsFromText(sample)
	got := make(map[string]bool)
	for _, a := range ips {
		got[a.String()] = true
	}
	for _, want := range []string{"185.151.146.196", "104.234.0.254", "154.16.183.41"} {
		if !got[want] {
			t.Fatalf("missing expected unlock IP %s in %v", want, got)
		}
	}
	for _, forbid := range []string{"127.0.0.1", "192.168.1.10", "192.133.76.0"} {
		if got[forbid] {
			t.Fatalf("unexpected private/network IP %s leaked into %v", forbid, got)
		}
	}
}
