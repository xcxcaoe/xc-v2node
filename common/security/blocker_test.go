package security

import (
	"os/exec"
	"strings"
	"testing"

	xlog "github.com/xtls/xray-core/common/log"
)

func TestSanitizeBlocklistProtectsPanelAndPrivate(t *testing.T) {
	raw := []string{
		"35.210.76.225",
		"35.210.76.0/24",
		"23.80.88.6",        // panel IP (protected)
		"23.80.88.0/24",     // contains panel IP -> MUST be rejected!
		"127.0.0.1",         // loopback -> MUST be rejected!
		"10.0.0.1",          // private -> MUST be rejected!
		"1.0.0.0/8",         // too broad (< /16) -> MUST be rejected!
		"2001:db8::/32",     // valid v6 prefix
		"2606:4700:4700::1111",
	}
	protected := []string{"23.80.88.6"}
	addrs, prefixes, v4, v6 := SanitizeBlocklist(raw, protected)

	if len(v4) != 2 {
		t.Fatalf("expected 2 safe IPv4 entries, got %v", v4)
	}
	if len(v6) != 2 {
		t.Fatalf("expected 2 safe IPv6 entries, got %v", v6)
	}
	for _, e := range v4 {
		if e == "23.80.88.6" || e == "23.80.88.0/24" || e == "127.0.0.1" || e == "1.0.0.0/8" {
			t.Fatalf("protected or invalid entry leaked into v4 blocklist: %s", e)
		}
	}
	if len(addrs) == 0 || len(prefixes) == 0 {
		t.Fatalf("expected both addr and prefix parsed")
	}
}

func TestNodeGuardTeeResolvesActiveNodeAndReason(t *testing.T) {
	_ = DrainNodeGuardHits()
	RegisterActiveNode("[https://nskan.com]-trojan:49", 49, "trojan", 443)
	defer UnregisterActiveNode("[https://nskan.com]-trojan:49")

	tee := NewNodeGuardTee(nil)
	tee.Handle(&xlog.AccessMessage{
		From:   "tcp:35.210.76.225:54321",
		Status: xlog.AccessRejected,
		Reason: "not a valid user",
	})
	hits := DrainNodeGuardHits()
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	h := hits[0]
	if h.IP != "35.210.76.225" || h.NodeID != 49 || h.DstPort != 443 || h.Protocol != "trojan" || h.Reason != "trojan_bad_user" {
		t.Fatalf("unexpected detailed hit: %+v", h)
	}
}

func TestSplitDisjointElementsRemovesOverlaps(t *testing.T) {
	elems := []string{
		"35.210.76.225",
		"35.210.76.0/24",
		"35.210.76.128/25",
		"45.148.10.99",
		"45.148.10.0/24",
		"8.8.8.8",
	}
	ips, nets := SplitDisjointElements(elems)
	if len(ips) != 1 || ips[0] != "8.8.8.8" {
		t.Fatalf("expected only uncovered IP 8.8.8.8, got %v", ips)
	}
	if len(nets) != 2 || nets[0] != "35.210.76.0/24" || nets[1] != "45.148.10.0/24" {
		t.Fatalf("expected 2 disjoint /24 nets without covered /25, got %v", nets)
	}
}

func TestBuildNftFlushAndFillScriptAndParseDrops(t *testing.T) {
	script := BuildNftFlushAndFillScript(
		[]string{"1.2.3.4", "35.210.76.225", "35.210.76.0/24"},
		[]string{"2606:4700:4700::1111", "2001:db8::/32"},
		[]string{"23.80.88.6"},
		[]string{"2400:6180:0:d0::1234:5678"},
	)
	if !strings.Contains(script, "flush set inet xc_nodeguard block_v4_ip") ||
		!strings.Contains(script, "add element inet xc_nodeguard block_v4_ip { 1.2.3.4 }") ||
		!strings.Contains(script, "add element inet xc_nodeguard block_v4_net { 35.210.76.0/24 }") ||
		strings.Contains(script, "35.210.76.225") ||
		!strings.Contains(script, "add element inet xc_nodeguard block_v6_ip { 2606:4700:4700::1111 }") ||
		!strings.Contains(script, "add element inet xc_nodeguard block_v6_net { 2001:db8::/32 }") {
		t.Fatalf("unexpected nft script:\n%s", script)
	}

	sample := `table inet xc_nodeguard {
	chain input {
		type filter hook input priority -10; policy accept;
		iifname "lo" return
		tcp dport 22 return
		ip saddr @block_v4_ip counter packets 142 bytes 8520 drop
		ip saddr @block_v4_net counter packets 18 bytes 1080 drop
		ip6 saddr @block_v6_ip counter packets 5 bytes 360 drop
		ip6 saddr @block_v6_net counter packets 0 bytes 0 drop
	}
}`
	pkts, bytesCnt := ParseNftChainDrops(sample)
	if pkts != 165 || bytesCnt != 9960 {
		t.Fatalf("expected 165 pkts / 9960 bytes, got %d / %d", pkts, bytesCnt)
	}
}

func TestLinuxNftLiveSmoke(t *testing.T) {
	// 仅在拥有 root 权限且安装了 nft 的 Linux 宿主机上实测真实内核加载与卸载
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	defer FlushBlocklist()
	ApplyBlocklist(
		[]string{
			"198.51.100.10",
			"198.51.100.20",
			"203.0.113.0/24",
			"203.0.113.55",
			"2001:db8:abcd::1",
			"2001:db8:beef::/48",
		},
		[]string{"127.0.0.1"},
	)
	st := GetFirewallStatus()
	if st.Backend != "nft" {
		t.Fatalf("expected live backend=nft, got %+v", st)
	}
	if st.RulesCount != 6 {
		t.Fatalf("expected 6 rules, got %+v", st)
	}
	// 第二次原子更新验证热更不报错
	ApplyBlocklist([]string{"198.51.100.11", "203.0.113.0/24"}, []string{"127.0.0.1"})
	st2 := GetFirewallStatus()
	if st2.Backend != "nft" || st2.RulesCount != 2 {
		t.Fatalf("expected updated nft rules=2, got %+v", st2)
	}
	FlushBlocklist()
	st3 := GetFirewallStatus()
	if st3.Backend != "off" || st3.RulesCount != 0 {
		t.Fatalf("expected flushed status off/0, got %+v", st3)
	}
}
