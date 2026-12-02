package security

import (
	"crypto/tls"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSniffDecoyPayload_TLSClientHelloSNI(t *testing.T) {
	const wantUUID = "c4b20356-0000-4001-9ab1-23456789abcd"
	const sniHost = wantUUID + ".sni.qnnn.org"

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tc := tls.Client(c1, &tls.Config{
			ServerName:         sniHost,
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
		_ = tc.Close()
	}()

	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, err := c2.Read(buf)
	if err != nil && n == 0 {
		t.Fatalf("failed reading TLS ClientHello: %v", err)
	}

	gotUUID, gotUA := sniffDecoyPayload(buf[:n])
	if gotUUID != wantUUID {
		t.Fatalf("sniffDecoyPayload UUID = %q, want %q (ua=%q)", gotUUID, wantUUID, gotUA)
	}
	if !strings.Contains(gotUA, "tls-sni:"+sniHost) {
		t.Fatalf("sniffDecoyPayload UA = %q, want to contain tls-sni:%s", gotUA, sniHost)
	}
}

func TestSniffDecoyPayload_VLESSv0Header(t *testing.T) {
	const wantUUID = "c4b20356-0000-4001-9ab1-23456789abcd"
	rawHex := strings.ReplaceAll(wantUUID, "-", "")
	uuidBytes, err := hex.DecodeString(rawHex)
	if err != nil {
		t.Fatal(err)
	}
	pkt := append([]byte{0x00}, uuidBytes...)
	pkt = append(pkt, 0x00, 0x01)

	gotUUID, gotUA := sniffDecoyPayload(pkt)
	if gotUUID != wantUUID {
		t.Fatalf("VLESS UUID = %q, want %q", gotUUID, wantUUID)
	}
	if gotUA != "vless-uuid:"+wantUUID {
		t.Fatalf("VLESS UA = %q, want vless-uuid:%s", gotUA, wantUUID)
	}
}

func TestHoneypotDedup_PreservesDistinctCanaryUUIDs(t *testing.T) {
	hp := NewHoneypotManager()
	hp.recordWithKey("1.2.3.4", "tcp_scan", "2222", "canary-uuid:c4b20001-0000-4001-9ab1-23456789abcd", "c4b20001-0000-4001-9ab1-23456789abcd")
	hp.recordWithKey("1.2.3.4", "tcp_scan", "2222", "canary-uuid:c4b20002-0000-4002-9ab1-23456789abcd", "c4b20002-0000-4002-9ab1-23456789abcd")
	// Duplicate of first UUID within 60s should still be deduped
	hp.recordWithKey("1.2.3.4", "tcp_scan", "2222", "canary-uuid:c4b20001-0000-4001-9ab1-23456789abcd", "c4b20001-0000-4001-9ab1-23456789abcd")

	evs := hp.DrainHoneypotEvents()
	if len(evs) != 2 {
		t.Fatalf("expected 2 distinct canary events, got %d: %+v", len(evs), evs)
	}
}
