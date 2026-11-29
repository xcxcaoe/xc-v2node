package security

import (
	"errors"
	"net"
	"testing"

	xlog "github.com/xtls/xray-core/common/log"
	"github.com/wyx2685/v2node/machine"
)

func TestIsPublicIP(t *testing.T) {
	if IsPublicIP("127.0.0.1") || IsPublicIP("192.168.1.1") || IsPublicIP("10.0.0.5") || IsPublicIP("::1") {
		t.Fatal("private/loopback should not be public")
	}
	if !IsPublicIP("1.1.1.1") || !IsPublicIP("2001:4860:4860::8888") {
		t.Fatal("public IP should return true")
	}
}

func TestNodeGuardTee(t *testing.T) {
	_ = DrainNodeGuardHits()
	tee := NewNodeGuardTee(nil)
	tee.Handle(&xlog.AccessMessage{
		From:   &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 54321},
		Status: xlog.AccessRejected,
		Reason: errors.New("invalid user: 123e4567-e89b-12d3-a456-426614174000"),
	})
	hits := DrainNodeGuardHits()
	if len(hits) != 1 || hits[0].IP != "8.8.8.8" || hits[0].UUID != "123e4567-e89b-12d3-a456-426614174000" {
		t.Fatalf("unexpected hits: %+v", hits)
	}
}

func TestHoneypotDedupAndExclude(t *testing.T) {
	m := NewHoneypotManager()
	defer m.Close()
	m.Apply(&machine.HoneypotConfig{
		Enabled:    true,
		ExcludeIPs: []string{"1.2.3.4"},
	})
	m.record("1.2.3.4", "tcp_scan", "2222", "")
	m.record("9.9.9.9", "tcp_scan", "2222", "")
	m.record("9.9.9.9", "tcp_scan", "2222", "")
	ev := m.DrainHoneypotEvents()
	if len(ev) != 1 || ev[0].IP != "9.9.9.9" {
		t.Fatalf("expected 1 deduped event for 9.9.9.9, got %+v", ev)
	}
}

func TestSSHFailRegexParsing(t *testing.T) {
	m := NewHoneypotManager()
	defer m.Close()
	m.Apply(&machine.HoneypotConfig{Enabled: true})
	m.parseSSHLine("Failed password for invalid user testuser from 167.148.6.89 port 51234 ssh2")
	m.parseSSHLine("Connection closed by authenticating user root 203.0.113.5 port 44444 [preauth]")
	m.parseSSHLine("Accepted publickey for root from 8.8.8.8 port 22 ssh2")
	ev := m.DrainHoneypotEvents()
	if len(ev) != 1 || ev[0].IP != "167.148.6.89" || ev[0].Kind != "ssh" || ev[0].PathOrPort != "22" {
		t.Fatalf("unexpected ssh events: %+v", ev)
	}
}
