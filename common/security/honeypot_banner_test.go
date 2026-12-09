package security

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

func TestHandleDecoyConnSSHBanner(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	done := make(chan string, 1)
	go func() {
		defer srv.Close()
		_, ua := handleDecoyConn(srv, 2222)
		done <- ua
	}()

	_ = cli.SetDeadline(time.Now().Add(2 * time.Second))
	banner, err := bufio.NewReader(cli).ReadString('\n')
	if err != nil || !strings.HasPrefix(banner, "SSH-2.0-OpenSSH_") {
		t.Fatalf("expected SSH banner, got %q (err=%v)", banner, err)
	}
	_, _ = cli.Write([]byte("SSH-2.0-libssh_0.10.6\r\n"))
	ua := <-done
	if !strings.Contains(ua, "SSH-2.0-libssh_0.10.6") {
		t.Fatalf("expected captured ssh client banner, got %q", ua)
	}
}

func TestHandleDecoyConnRedisAndHTTP(t *testing.T) {
	// Redis test
	srv, cli := net.Pipe()
	done := make(chan string, 1)
	go func() {
		defer srv.Close()
		_, ua := handleDecoyConn(srv, 6379)
		done <- ua
	}()
	_ = cli.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = cli.Write([]byte("INFO\r\n"))
	reply, err := bufio.NewReader(cli).ReadString('\n')
	if err != nil || !strings.Contains(reply, "NOAUTH") {
		t.Fatalf("expected Redis NOAUTH reply, got %q (err=%v)", reply, err)
	}
	_, _ = cli.Write([]byte("AUTH mypass123\r\n"))
	_ = cli.Close()
	ua := <-done
	if !strings.Contains(ua, "redis:") || !strings.Contains(ua, "AUTH mypass123") {
		t.Fatalf("expected redis capture, got %q", ua)
	}

	// HTTP /.env decoy test
	srv2, cli2 := net.Pipe()
	done2 := make(chan string, 1)
	go func() {
		defer srv2.Close()
		_, ua2 := handleDecoyConn(srv2, 8080)
		done2 <- ua2
	}()
	_ = cli2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = cli2.Write([]byte("GET /.env HTTP/1.1\r\nHost: test\r\nUser-Agent: MasscanBot/1.0\r\n\r\n"))
	buf := make([]byte, 512)
	n, _ := cli2.Read(buf)
	_ = cli2.Close()
	resp := string(buf[:n])
	if !strings.Contains(resp, "200 OK") || !strings.Contains(resp, "xc-decoy-trap") {
		t.Fatalf("expected fake .env response, got %q", resp)
	}
	ua2 := <-done2
	if !strings.Contains(ua2, "GET /.env") || !strings.Contains(ua2, "MasscanBot/1.0") {
		t.Fatalf("expected http ua capture, got %q", ua2)
	}
}

func TestGetFirewallStatusAndMemDrops(t *testing.T) {
	ApplyBlocklist([]string{"198.51.100.55"}, nil)
	defer FlushBlocklist()
	if !IsBlockedIP("198.51.100.55") {
		t.Fatalf("expected 198.51.100.55 to be blocked")
	}
	st := GetFirewallStatus()
	if st.RulesCount < 1 || st.DroppedPackets < 1 {
		t.Fatalf("unexpected firewall status: %+v", st)
	}
}
