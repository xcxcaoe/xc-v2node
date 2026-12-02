package security

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	xlog "github.com/xtls/xray-core/common/log"
	"github.com/wyx2685/v2node/machine"
)

var (
	uuidRegex = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	ngMu      sync.Mutex
	ngBuf     []machine.NodeGuardHit
)

const maxNodeGuardBuf = 500

// NodeGuardTee 包装 Xray 日志处理器，捕获 AccessRejected 事件并保留原有日志输出。
type NodeGuardTee struct {
	inner xlog.Handler
}

// NewNodeGuardTee 创建带 NodeGuard 捕获的日志处理器。
func NewNodeGuardTee(inner xlog.Handler) xlog.Handler {
	return &NodeGuardTee{inner: inner}
}

func (t *NodeGuardTee) Handle(msg xlog.Message) {
	if t.inner != nil {
		t.inner.Handle(msg)
	}
	am, ok := msg.(*xlog.AccessMessage)
	if !ok || am == nil || am.Status != xlog.AccessRejected {
		return
	}
	ipStr, port := parseFromAddr(am.From)
	if !IsPublicIP(ipStr) {
		return
	}
	reasonStr := ""
	if am.Reason != nil {
		reasonStr = fmt.Sprint(am.Reason)
	}
	uuid := uuidRegex.FindString(reasonStr)
	RecordNodeGuardHit(ipStr, uuid, port)
}

// RecordNodeGuardHit 记录单条节点入口/诱饵端口被拒或金丝雀水印命中记录。
func RecordNodeGuardHit(ipStr, uuidStr string, port int) {
	ipStr = strings.TrimSpace(ipStr)
	if !IsPublicIP(ipStr) {
		return
	}
	ngMu.Lock()
	if len(ngBuf) < maxNodeGuardBuf {
		ngBuf = append(ngBuf, machine.NodeGuardHit{
			IP:   ipStr,
			UUID: strings.ToLower(strings.TrimSpace(uuidStr)),
			Port: port,
			Ts:   time.Now().Unix(),
		})
	}
	ngMu.Unlock()
}

// DrainNodeGuardHits 取出并清空当前缓冲的被拒连接记录。
func DrainNodeGuardHits() []machine.NodeGuardHit {
	ngMu.Lock()
	defer ngMu.Unlock()
	if len(ngBuf) == 0 {
		return nil
	}
	out := ngBuf
	ngBuf = nil
	return out
}

func parseFromAddr(from any) (string, int) {
	if from == nil {
		return "", 0
	}
	switch v := from.(type) {
	case *net.TCPAddr:
		return v.IP.String(), v.Port
	case *net.UDPAddr:
		return v.IP.String(), v.Port
	}
	raw := strings.TrimSpace(fmt.Sprint(from))
	raw = strings.TrimPrefix(raw, "tcp:")
	raw = strings.TrimPrefix(raw, "udp:")
	host, portStr, err := net.SplitHostPort(raw)
	if err == nil {
		p, _ := strconv.Atoi(portStr)
		return host, p
	}
	return raw, 0
}

// IsPublicIP 判断是否为公网单播 IP（排除回环、内网、链路本地与保留地址）。
func IsPublicIP(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast() && !addr.IsMulticast()
}
