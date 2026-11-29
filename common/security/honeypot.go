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
	sshStop   chan struct{}
	closed    bool
}

func NewHoneypotManager() *HoneypotManager {
	return &HoneypotManager{
		listeners: make(map[int]net.Listener),
		exclude:   make(map[string]struct{}),
		dedup:     make(map[string]int64),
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
		_ = conn.Close()
		m.record(ip, "tcp_scan", strconv.Itoa(port), "")
	}
}

func (m *HoneypotManager) record(ip, kind, pathOrPort, ua string) {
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
	key := kind + "|" + ip + "|" + pathOrPort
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
