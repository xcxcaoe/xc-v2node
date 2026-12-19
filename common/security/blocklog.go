package security

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const maxPendingBlockEvents = 256

// BlockLogEvent 描述内核防火墙拦截到的一次聚合拒连记录（按源IP + 协议 + 目标端口聚合）。
type BlockLogEvent struct {
	IP      string
	Proto   string
	DstPort int
	Count   int
	FirstTs int64
	LastTs  int64
}

// ParseKernelBlockLogLine 解析带有 XC_NG_BLK 前缀的 Linux netfilter 内核日志行。
// 示例：XC_NG_BLK IN=eth0 OUT= MAC=... SRC=1.2.3.4 DST=5.6.7.8 LEN=60 ... PROTO=TCP SPT=54321 DPT=23221 ...
func ParseKernelBlockLogLine(line string) (ip string, proto string, dstPort int, ok bool) {
	idx := strings.Index(line, strings.TrimSpace(BlockLogPrefix))
	if idx < 0 {
		return "", "", 0, false
	}
	rest := line[idx:]
	var rawSrc, rawProto string
	var port int
	for _, tok := range strings.Fields(rest) {
		switch {
		case strings.HasPrefix(tok, "SRC="):
			rawSrc = strings.TrimPrefix(tok, "SRC=")
		case strings.HasPrefix(tok, "PROTO="):
			rawProto = strings.ToUpper(strings.TrimPrefix(tok, "PROTO="))
		case strings.HasPrefix(tok, "DPT="):
			if p, err := strconv.Atoi(strings.TrimPrefix(tok, "DPT=")); err == nil && p >= 0 && p <= 65535 {
				port = p
			}
		}
	}
	if rawSrc == "" {
		return "", "", 0, false
	}
	addr, err := netip.ParseAddr(rawSrc)
	if err != nil {
		return "", "", 0, false
	}
	addr = addr.Unmap()
	if !IsPublicIP(addr.String()) {
		return "", "", 0, false
	}
	if rawProto == "" {
		rawProto = "OTHER"
	} else if rawProto == "6" {
		rawProto = "TCP"
	} else if rawProto == "17" {
		rawProto = "UDP"
	}
	return addr.String(), rawProto, port, true
}

// BlockEventMonitor 在 Linux 上以低开销流式监听内核 XC_NG_BLK 拒连日志，聚合后供节点机周期上报面板。
type BlockEventMonitor struct {
	mu     sync.Mutex
	events map[string]*BlockLogEvent
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewBlockEventMonitor() *BlockEventMonitor {
	ctx, cancel := context.WithCancel(context.Background())
	m := &BlockEventMonitor{
		events: make(map[string]*BlockLogEvent),
		cancel: cancel,
	}
	if runtime.GOOS == "linux" {
		m.wg.Add(1)
		go m.watchLoop(ctx)
	}
	return m
}

func (m *BlockEventMonitor) Close() {
	if m == nil {
		return
	}
	if m.cancel != nil {
		m.cancel()
	}
	m.wg.Wait()
}

func (m *BlockEventMonitor) Record(ip, proto string, dstPort int, ts int64) {
	if m == nil || ip == "" {
		return
	}
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	if proto == "" {
		proto = "OTHER"
	}
	// 按 ip|proto 聚合（同一扫描器扫几十个随机高位端口就地合并计数，避免上报刷爆面板数据库）
	key := fmt.Sprintf("%s|%s", ip, proto)
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.events[key]; ok {
		existing.Count++
		if existing.DstPort == 0 && dstPort > 0 {
			existing.DstPort = dstPort
		}
		if ts > existing.LastTs {
			existing.LastTs = ts
		}
		if ts < existing.FirstTs {
			existing.FirstTs = ts
		}
		return
	}
	if len(m.events) >= maxPendingBlockEvents {
		return
	}
	m.events[key] = &BlockLogEvent{
		IP:      ip,
		Proto:   proto,
		DstPort: dstPort,
		Count:   1,
		FirstTs: ts,
		LastTs:  ts,
	}
}

func (m *BlockEventMonitor) Drain() []BlockLogEvent {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.events) == 0 {
		return nil
	}
	out := make([]BlockLogEvent, 0, len(m.events))
	for _, ev := range m.events {
		out = append(out, *ev)
	}
	m.events = make(map[string]*BlockLogEvent)
	return out
}

func resolveKernelLogCmd() (string, []string) {
	if bin, err := exec.LookPath("journalctl"); err == nil && bin != "" {
		return bin, []string{"-k", "-n", "0", "-f", "-o", "cat"}
	}
	if bin, err := exec.LookPath("dmesg"); err == nil && bin != "" {
		return bin, []string{"-w"}
	}
	return "", nil
}

func (m *BlockEventMonitor) watchLoop(ctx context.Context) {
	defer m.wg.Done()
	bin, args := resolveKernelLogCmd()
	if bin == "" {
		return
	}
	backoff := 3 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		cmd := exec.CommandContext(ctx, bin, args...)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			log.WithField("err", err).Debug("NodeGuard 内核拒连日志管道打开失败")
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		if err := cmd.Start(); err != nil {
			log.WithField("err", err).Debug("NodeGuard 内核拒连日志监听启动失败")
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 0, 16*1024), 128*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if ip, proto, dpt, ok := ParseKernelBlockLogLine(line); ok {
				m.Record(ip, proto, dpt, time.Now().Unix())
			}
		}
		_ = cmd.Wait()
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			if backoff < 30*time.Second {
				backoff *= 2
			}
		}
	}
}
