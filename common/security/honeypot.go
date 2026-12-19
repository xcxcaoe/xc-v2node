package security

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/wyx2685/v2node/machine"
)

var (
	sshFailRegex = regexp.MustCompile(`(?i)(?:Failed password for|Invalid user|Connection closed by authenticating user|Disconnected from authenticating user).*?\bfrom\s+([0-9a-fA-F.:]+)`)
)

// HoneypotManager 管理本机 SSH 爆破日志监听与 TCP 诱饵端口（严格忽略 UDP，避免误伤 QUIC）。
type HoneypotManager struct {
	mu        sync.Mutex
	cfg       *machine.HoneypotConfig
	listeners map[int]net.Listener
	exclude   map[string]struct{}
	dedup     map[string]int64
	events    []machine.HoneypotEvent
	readSem   chan struct{}
	sshStop   chan struct{}
	closed    bool
}

func NewHoneypotManager() *HoneypotManager {
	return &HoneypotManager{
		listeners: make(map[int]net.Listener),
		exclude:   make(map[string]struct{}),
		dedup:     make(map[string]int64),
		readSem:   make(chan struct{}, 64),
	}
}

func (m *HoneypotManager) Apply(cfg *machine.HoneypotConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	if cfg == nil || !cfg.Enabled {
		m.stopAllLocked()
		m.cfg = cfg
		return
	}

	m.exclude = make(map[string]struct{}, len(cfg.ExcludeIPs))
	for _, ip := range cfg.ExcludeIPs {
		ip = strings.TrimSpace(ip)
		if ip != "" {
			m.exclude[ip] = struct{}{}
		}
	}

	// Reconcile TCP decoy ports
	wantPorts := make(map[int]struct{})
	for _, p := range cfg.TCPPorts {
		if p >= 1 && p <= 65535 && p != 22 {
			wantPorts[p] = struct{}{}
		}
	}
	for p, ln := range m.listeners {
		if _, ok := wantPorts[p]; !ok {
			_ = ln.Close()
			delete(m.listeners, p)
			log.Infof("蜜罐诱饵 TCP 端口 %d 已关闭", p)
		}
	}
	for p := range wantPorts {
		if _, ok := m.listeners[p]; ok {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", p))
		if err != nil {
			log.WithField("err", err).Warnf("蜜罐诱饵 TCP 端口 %d 启动跳过（可能已被占用）", p)
			continue
		}
		m.listeners[p] = ln
		log.Infof("蜜罐诱饵 TCP 端口 %d 已开启", p)
		go m.acceptLoop(p, ln)
	}

	// Reconcile SSH watcher
	if cfg.SSHWatch && m.sshStop == nil {
		m.sshStop = make(chan struct{})
		go m.watchSSHLogs(m.sshStop)
		log.Info("蜜罐 SSH 爆破日志监控已开启")
	} else if !cfg.SSHWatch && m.sshStop != nil {
		close(m.sshStop)
		m.sshStop = nil
		log.Info("蜜罐 SSH 爆破日志监控已关闭")
	}

	cp := *cfg
	cp.TCPPorts = slices.Clone(cfg.TCPPorts)
	cp.ExcludeIPs = slices.Clone(cfg.ExcludeIPs)
	m.cfg = &cp
}

func (m *HoneypotManager) stopAllLocked() {
	for p, ln := range m.listeners {
		_ = ln.Close()
		delete(m.listeners, p)
	}
	if m.sshStop != nil {
		close(m.sshStop)
		m.sshStop = nil
	}
}

// ActivePorts 返回当前实际监听成功的 TCP 诱饵端口列表（升序）。
func (m *HoneypotManager) ActivePorts() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.listeners) == 0 {
		return nil
	}
	out := make([]int, 0, len(m.listeners))
	for p := range m.listeners {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func (m *HoneypotManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.stopAllLocked()
}

func (m *HoneypotManager) acceptLoop(port int, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		ip = strings.TrimSpace(ip)
		if !IsPublicIP(ip) || m.isExcluded(ip) {
			_ = conn.Close()
			continue
		}
		select {
		case m.readSem <- struct{}{}:
			go func(c net.Conn, remoteIP string, dstPort int) {
				defer func() {
					_ = c.Close()
					<-m.readSem
				}()
				uuidStr, metaUA := handleDecoyConn(c, dstPort)
				RecordLocalThreat(remoteIP, "honeypot")
				if uuidStr != "" {
					RecordNodeGuardHitDetailed(remoteIP, uuidStr, dstPort, 0, "honeypot", "honeypot_probe")
				}
				m.recordWithKey(remoteIP, "tcp_scan", strconv.Itoa(dstPort), metaUA, uuidStr)
			}(conn, ip, port)
		default:
			_ = conn.Close()
			m.recordWithKey(ip, "tcp_scan", strconv.Itoa(port), "", "")
		}
	}
}

func (m *HoneypotManager) isExcluded(ip string) bool {
	m.mu.Lock()
	_, excluded := m.exclude[ip]
	m.mu.Unlock()
	return excluded
}

// handleDecoyConn 对诱饵 TCP 连接执行轻量化、严格限时的低交互拟真应答（≤2s / ≤2KB），
// 诱骗自动化扫描器吐出客户端 Banner、Redis AUTH 或 HTTP 探测路径，同时完整保留 TLS SNI / VLESS 金丝雀嗅探。
func handleDecoyConn(c net.Conn, dstPort int) (string, string) {
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)

	// Server-speaks-first protocols (SSH / Telnet decoys)
	switch dstPort {
	case 2222, 2200, 2022, 22222:
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n"))
		_ = c.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		n, _ := c.Read(buf)
		uuidStr, metaUA := sniffDecoyPayload(buf[:n])
		if metaUA == "" && n > 0 {
			line := strings.TrimSpace(strings.SplitN(string(buf[:n]), "\n", 2)[0])
			line = sanitizeBannerText(line, 120)
			if line != "" {
				metaUA = "ssh_banner:" + line
			}
		}
		return uuidStr, metaUA
	case 2323:
		_, _ = c.Write([]byte("\r\nUbuntu 22.04.4 LTS\r\nlogin: "))
		_ = c.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		n, _ := c.Read(buf)
		uuidStr, metaUA := sniffDecoyPayload(buf[:n])
		if metaUA == "" && n > 0 {
			line := sanitizeBannerText(strings.TrimSpace(string(buf[:n])), 80)
			if line != "" {
				metaUA = "telnet_in:" + line
			}
		}
		return uuidStr, metaUA
	}

	// Client-speaks-first protocols (TLS / VLESS / Redis / HTTP / generic)
	_ = c.SetReadDeadline(time.Now().Add(1400 * time.Millisecond))
	n, _ := c.Read(buf)
	if n <= 0 {
		return "", ""
	}
	data := buf[:n]
	uuidStr, metaUA := sniffDecoyPayload(data)

	// Never send plaintext reply to TLS ClientHello (0x16 0x03)
	if len(data) >= 2 && data[0] == 0x16 && data[1] == 0x03 {
		return uuidStr, metaUA
	}

	// Redis decoy interactive reply
	if dstPort == 6379 || dstPort == 6380 {
		_, _ = c.Write([]byte("-NOAUTH Authentication required.\r\n"))
		_ = c.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
		buf2 := make([]byte, 512)
		n2, _ := c.Read(buf2)
		firstCmd := sanitizeBannerText(strings.ReplaceAll(string(data), "\r\n", " "), 90)
		if n2 > 0 {
			secondCmd := sanitizeBannerText(strings.ReplaceAll(string(buf2[:n2]), "\r\n", " "), 90)
			if secondCmd != "" {
				firstCmd = firstCmd + " | " + secondCmd
			}
		}
		if metaUA == "" && firstCmd != "" {
			metaUA = "redis:" + firstCmd
		}
		return uuidStr, metaUA
	}

	// HTTP / Web probe interactive decoy response
	if looksLikeHTTP(data) {
		method, path, ua := parseSimpleHTTPHead(string(data))
		if strings.Contains(strings.ToLower(path), ".env") || strings.Contains(strings.ToLower(path), ".git") {
			body := "APP_NAME=EdgeNode\nAPP_ENV=production\nAPI_KEY=xc-decoy-trap-00000000\n"
			resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			_, _ = c.Write([]byte(resp))
		} else {
			body := "<!doctype html><html><head><title>System Console</title></head><body><h3>Admin Login</h3><form method=post action=/login><input name=user><input type=password name=pass><button>Sign In</button></form></body></html>"
			resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			_, _ = c.Write([]byte(resp))
		}
		if uuidStr == "" {
			summary := strings.TrimSpace(method + " " + path)
			if ua != "" {
				summary += " | UA:" + ua
			}
			metaUA = sanitizeBannerText("http:"+summary, 180)
		}
		return uuidStr, metaUA
	}

	return uuidStr, metaUA
}

func looksLikeHTTP(b []byte) bool {
	for _, prefix := range []string{"GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "DELETE ", "CONNECT "} {
		if len(b) >= len(prefix) && string(b[:len(prefix)]) == prefix {
			return true
		}
	}
	return false
}

func parseSimpleHTTPHead(raw string) (string, string, string) {
	lines := strings.Split(raw, "\n")
	var method, path, ua string
	if len(lines) > 0 {
		parts := strings.Fields(strings.TrimSpace(lines[0]))
		if len(parts) >= 2 {
			method = parts[0]
			path = parts[1]
		}
	}
	for _, ln := range lines[1:] {
		low := strings.ToLower(strings.TrimSpace(ln))
		if strings.HasPrefix(low, "user-agent:") {
			ua = strings.TrimSpace(ln[len("user-agent:"):])
			break
		}
	}
	return method, path, ua
}

func sanitizeBannerText(s string, maxLen int) string {
	var sb strings.Builder
	for _, r := range s {
		if r >= 32 && r <= 126 {
			sb.WriteRune(r)
		} else if r == '\t' || r == ' ' {
			sb.WriteByte(' ')
		}
		if sb.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(sb.String())
}

// sniffDecoyPayload 从诱饵端口首包中提取金丝雀 UUID 与握手特征：
// 1) TLS ClientHello SNI（覆盖 Trojan/VMess+TLS/VLESS+TLS/AnyTLS 全客户端）
// 2) VLESS v0 TCP 明文头 [0x00][16-byte UUID]
// 3) 明文 HTTP / URI / 文本探测中的 UUID 与 User-Agent
func sniffDecoyPayload(data []byte) (string, string) {
	if len(data) == 0 {
		return "", ""
	}
	if sni := extractTLSSNI(data); sni != "" {
		uuidStr := strings.ToLower(uuidRegex.FindString(sni))
		if uuidStr != "" {
			return uuidStr, "canary-uuid:" + uuidStr + " tls-sni:" + sni
		}
		return "", "tls-sni:" + sni
	}
	// VLESS v0 TCP header: version 0x00 + 16-byte raw UUID
	if len(data) >= 17 && data[0] == 0x00 {
		raw := data[1:17]
		allZero := true
		for _, b := range raw {
			if b != 0 {
				allZero = false
				break
			}
		}
		if !allZero {
			uuidStr := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
				raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
			return uuidStr, "vless-uuid:" + uuidStr
		}
	}
	// Plaintext / HTTP probe
	limit := min(len(data), 512)
	var sb strings.Builder
	sb.Grow(limit)
	for _, b := range data[:limit] {
		if b >= 0x20 && b <= 0x7e || b == '\r' || b == '\n' || b == '\t' {
			sb.WriteByte(b)
		} else {
			sb.WriteByte(' ')
		}
	}
	ascii := sb.String()
	uuidStr := strings.ToLower(uuidRegex.FindString(ascii))
	ua := ""
	for _, line := range strings.Split(ascii, "\n") {
		lt := strings.TrimSpace(line)
		if len(lt) > 11 && strings.EqualFold(lt[:11], "user-agent:") {
			ua = strings.TrimSpace(lt[11:])
			break
		}
	}
	if ua == "" {
		if idx := strings.IndexAny(ascii, "\r\n"); idx > 0 {
			first := strings.TrimSpace(ascii[:idx])
			if strings.HasPrefix(first, "GET ") || strings.HasPrefix(first, "POST ") || strings.HasPrefix(first, "HEAD ") || strings.HasPrefix(first, "SSH-") {
				ua = first
			}
		}
	}
	if len(ua) > 200 {
		ua = ua[:200]
	}
	if uuidStr != "" {
		if ua != "" {
			return uuidStr, "canary-uuid:" + uuidStr + " " + ua
		}
		return uuidStr, "canary-uuid:" + uuidStr
	}
	return "", ua
}

// extractTLSSNI 从 TLS ClientHello 原始字节中解析 Server Name Indication (extension 0x0000)。
func extractTLSSNI(data []byte) string {
	// TLS record header: 0x16 (Handshake), version 0x03 0x00..0x04, 2-byte length
	if len(data) < 43 || data[0] != 0x16 || data[1] != 0x03 {
		return ""
	}
	// Handshake header: type 0x01 (ClientHello) + 3-byte length
	if data[5] != 0x01 {
		return ""
	}
	pos := 5 + 4 + 2 + 32 // record(5) + hs_hdr(4) + client_ver(2) + random(32)
	if pos >= len(data) {
		return ""
	}
	// Session ID
	sidLen := int(data[pos])
	pos += 1 + sidLen
	if pos+2 > len(data) {
		return ""
	}
	// Cipher Suites
	csLen := int(data[pos])<<8 | int(data[pos+1])
	pos += 2 + csLen
	if pos+1 > len(data) {
		return ""
	}
	// Compression Methods
	cmLen := int(data[pos])
	pos += 1 + cmLen
	if pos+2 > len(data) {
		return ""
	}
	// Extensions
	extTotal := int(data[pos])<<8 | int(data[pos+1])
	pos += 2
	end := min(pos+extTotal, len(data))
	for pos+4 <= end {
		extType := int(data[pos])<<8 | int(data[pos+1])
		extLen := int(data[pos+2])<<8 | int(data[pos+3])
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			// Server Name List: 2-byte list len, then entries [1-byte type, 2-byte len, host]
			listEnd := min(pos+2+(int(data[pos])<<8|int(data[pos+1])), pos+extLen)
			p := pos + 2
			for p+3 <= listEnd {
				nameType := data[p]
				nameLen := int(data[p+1])<<8 | int(data[p+2])
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 && nameLen <= 253 {
					return strings.ToLower(strings.TrimSpace(string(data[p : p+nameLen])))
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

func (m *HoneypotManager) record(ip, kind, pathOrPort, ua string) {
	m.recordWithKey(ip, kind, pathOrPort, ua, "")
}

func (m *HoneypotManager) recordWithKey(ip, kind, pathOrPort, ua, uuidKey string) {
	ip = strings.TrimSpace(ip)
	if !IsPublicIP(ip) {
		return
	}
	now := time.Now().Unix()
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, excluded := m.exclude[ip]; excluded {
		return
	}
	key := kind + "|" + ip + "|" + pathOrPort + "|" + strings.ToLower(strings.TrimSpace(uuidKey))
	if last, ok := m.dedup[key]; ok && now-last < 60 {
		return
	}
	if len(m.dedup) > 4096 {
		m.dedup = make(map[string]int64)
	}
	m.dedup[key] = now
	if len(m.events) < 500 {
		m.events = append(m.events, machine.HoneypotEvent{
			IP:         ip,
			Kind:       kind,
			PathOrPort: pathOrPort,
			UA:         ua,
		})
	}
}

// DrainHoneypotEvents 取出并清空当前缓冲的蜜罐事件。
func (m *HoneypotManager) DrainHoneypotEvents() []machine.HoneypotEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.events) == 0 {
		return nil
	}
	out := m.events
	m.events = nil
	return out
}

func (m *HoneypotManager) watchSSHLogs(stopCh <-chan struct{}) {
	candidates := []string{"/var/log/auth.log", "/var/log/secure"}
	var activePath string
	var offset int64

	findFile := func() string {
		for _, p := range candidates {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
		return ""
	}

	activePath = findFile()
	if activePath == "" {
		if jctl, err := exec.LookPath("journalctl"); err == nil && jctl != "" {
			m.watchSSHJournal(jctl, stopCh)
			return
		}
	} else {
		if st, err := os.Stat(activePath); err == nil {
			offset = st.Size()
		}
	}

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if activePath == "" {
				activePath = findFile()
				if activePath == "" {
					continue
				}
				if st, err := os.Stat(activePath); err == nil {
					offset = st.Size()
				}
				continue
			}
			st, err := os.Stat(activePath)
			if err != nil {
				activePath = ""
				offset = 0
				continue
			}
			if st.Size() < offset {
				offset = 0
			}
			if st.Size() == offset {
				continue
			}
			f, err := os.Open(activePath)
			if err != nil {
				continue
			}
			_, _ = f.Seek(offset, io.SeekStart)
			reader := bufio.NewReader(f)
			for {
				line, err := reader.ReadString('\n')
				if len(line) > 0 {
					m.parseSSHLine(line)
				}
				if err != nil {
					break
				}
			}
			if cur, err := f.Seek(0, io.SeekCurrent); err == nil {
				offset = cur
			}
			_ = f.Close()
		}
	}
}

func (m *HoneypotManager) parseSSHLine(line string) {
	if matches := sshFailRegex.FindStringSubmatch(line); len(matches) >= 2 {
		trimmed := strings.TrimSpace(line)
		if len(trimmed) > 200 {
			trimmed = trimmed[:200]
		}
		m.record(matches[1], "ssh", "22", trimmed)
	}
}

func (m *HoneypotManager) watchSSHJournal(jctl string, stopCh <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-stopCh
		cancel()
	}()

	for {
		if ctx.Err() != nil {
			return
		}
		cmd := exec.CommandContext(ctx, jctl, "-u", "ssh", "-u", "sshd", "-n", "0", "-f", "--no-pager", "-o", "cat")
		stdout, err := cmd.StdoutPipe()
		if err != nil || cmd.Start() != nil {
			select {
			case <-stopCh:
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			m.parseSSHLine(scanner.Text())
		}
		_ = cmd.Wait()
		select {
		case <-stopCh:
			return
		case <-time.After(5 * time.Second):
		}
	}
}
