package security

import (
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
