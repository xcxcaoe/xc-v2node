package security

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	xlog "github.com/xtls/xray-core/common/log"
	"github.com/wyx2685/v2node/machine"
)

type activeNodeMeta struct {
	Tag        string
	NodeID     int
	Protocol   string
	ListenPort int
}

var (
	uuidRegex       = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	ngMu            sync.Mutex
	ngBuf           []machine.NodeGuardHit
	nodeMetaMu      sync.RWMutex
	nodeByTag       = make(map[string]activeNodeMeta)
	poisonedUUIDMu  sync.RWMutex
	poisonedUUIDSet = make(map[string]struct{})
)

const maxNodeGuardBuf = 500

// SetPoisonedUUIDs 热更新面板下发的已静默投毒/隔离内鬼用户 UUID 集合，用于节点入口实时识别并毫秒拉黑拨号探测 IP。
func SetPoisonedUUIDs(uuids []string) {
	next := make(map[string]struct{}, len(uuids))
	for _, raw := range uuids {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s != "" {
			next[s] = struct{}{}
		}
	}
	poisonedUUIDMu.Lock()
	poisonedUUIDSet = next
	poisonedUUIDMu.Unlock()
}

// IsPoisonedUUID 零争用判断给定 UUID 是否属于面板已标记的静默投毒/高危内鬼账号。
func IsPoisonedUUID(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	poisonedUUIDMu.RLock()
	_, ok := poisonedUUIDSet[s]
	poisonedUUIDMu.RUnlock()
	return ok
}

// RegisterActiveNode 注册当前运行的业务节点元数据，用于精确定位被探测的目标节点与监听端口。
func RegisterActiveNode(tag string, nodeID int, protocol string, listenPort int) {
	if strings.TrimSpace(tag) == "" {
		return
	}
	nodeMetaMu.Lock()
	nodeByTag[tag] = activeNodeMeta{
		Tag:        tag,
		NodeID:     nodeID,
		Protocol:   strings.ToLower(strings.TrimSpace(protocol)),
		ListenPort: listenPort,
	}
	nodeMetaMu.Unlock()
}

// UnregisterActiveNode 注销已停止的业务节点元数据。
func UnregisterActiveNode(tag string) {
	if strings.TrimSpace(tag) == "" {
		return
	}
	nodeMetaMu.Lock()
	delete(nodeByTag, tag)
	nodeMetaMu.Unlock()
}

func resolveTargetNode(dstPort int, protoHint string) (int, string, int) {
	nodeMetaMu.RLock()
	defer nodeMetaMu.RUnlock()
	if len(nodeByTag) == 0 {
		return 0, protoHint, dstPort
	}
	// 1. 优先按精确监听端口匹配（如有协议线索则联合匹配）
	if dstPort > 0 {
		var portMatch *activeNodeMeta
		for _, m := range nodeByTag {
			if m.ListenPort == dstPort {
				cp := m
				if protoHint != "" && m.Protocol == protoHint {
					return m.NodeID, m.Protocol, m.ListenPort
				}
				if portMatch == nil {
					portMatch = &cp
				}
			}
		}
		if portMatch != nil {
			return portMatch.NodeID, portMatch.Protocol, portMatch.ListenPort
		}
	}
	// 2. 若端口未命中（如 UDP 或极短连接已关闭），按协议线索唯一匹配
	if protoHint != "" {
		var matched []activeNodeMeta
		for _, m := range nodeByTag {
			if m.Protocol == protoHint || (protoHint == "hysteria" && (m.Protocol == "hysteria" || m.Protocol == "hysteria2")) {
				matched = append(matched, m)
			}
		}
		if len(matched) == 1 {
			return matched[0].NodeID, matched[0].Protocol, matched[0].ListenPort
		}
	}
	// 3. 若本机仅运行 1 个节点，直接归属该唯一节点
	if len(nodeByTag) == 1 {
		for _, m := range nodeByTag {
			return m.NodeID, m.Protocol, m.ListenPort
		}
	}
	return 0, protoHint, dstPort
}

func classifyRejectReason(reasonStr string) (string, string) {
	l := strings.ToLower(strings.TrimSpace(reasonStr))
	switch {
	case strings.Contains(l, "not trojan protocol"):
		return "trojan_bad_proto", "trojan"
	case strings.Contains(l, "not a valid user") && !strings.Contains(l, "vless"):
		return "trojan_bad_user", "trojan"
	case strings.Contains(l, "trojan"):
		return "trojan_rejected", "trojan"
	case strings.Contains(l, "vless"):
		return "vless_bad_uuid", "vless"
	case strings.Contains(l, "vmess") || strings.Contains(l, "invalid user"):
		return "vmess_bad_auth", "vmess"
	case strings.Contains(l, "anytls") || strings.Contains(l, "padding"):
		return "anytls_bad_auth", "anytls"
	case strings.Contains(l, "hysteria") || strings.Contains(l, "quic"):
		return "hy2_bad_req", "hysteria2"
	case strings.Contains(l, "shadowsocks") || strings.Contains(l, "aead"):
		return "ss_bad_auth", "shadowsocks"
	case strings.Contains(l, "tuic"):
		return "tuic_bad_auth", "tuic"
	case l != "":
		return "auth_rejected", ""
	default:
		return "access_rejected", ""
	}
}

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
	if !ok || am == nil {
		return
	}
	ipStr, remotePort := parseFromAddr(am.From)
	if !IsPublicIP(ipStr) {
		return
	}
	if am.Status == xlog.AccessAccepted {
		MarkAuthorizedIP(ipStr)
		return
	}
	if am.Status != xlog.AccessRejected {
		return
	}
	reasonStr := ""
	if am.Reason != nil {
		reasonStr = fmt.Sprint(am.Reason)
	}
	uuid := uuidRegex.FindString(reasonStr)
	reasonCode, protoHint := classifyRejectReason(reasonStr)
	dstPort := lookupLocalPortByRemote(ipStr, remotePort)
	nodeID, resolvedProto, resolvedPort := resolveTargetNode(dstPort, protoHint)
	if resolvedPort == 0 {
		resolvedPort = dstPort
	}
	if uuid != "" && IsPoisonedUUID(uuid) {
		// 已静默投毒内鬼持旧真实节点配置（常经住宅拨号池 IP）继续试探节点机：
		// 立即标记 poisoned_uuid_probe 回传面板待审关联证据，并将该来源 IP 毫秒级记入本机动态黑洞（严格保护白名单/解锁机/正常在线用户）。
		reasonCode = "poisoned_uuid_probe"
		RecordLocalThreat(ipStr, "poisoned_uuid")
	} else if uuid == "" && (reasonCode == "trojan_bad_proto" || reasonCode == "access_rejected" || reasonCode == "auth_rejected" || reasonCode == "hy2_bad_req" || reasonCode == "ss_bad_auth" || reasonCode == "tuic_bad_auth") {
		// 防误伤：仅对无 UUID 的陌生协议乱扫（非到期/旧订阅用户重连）计入本机动态黑洞阈值；普通未知 UUID 仅上报面板审计
		RecordLocalThreat(ipStr, "nodeguard")
	}
	RecordNodeGuardHitDetailed(ipStr, uuid, resolvedPort, nodeID, resolvedProto, reasonCode)
}

// RecordNodeGuardHit 记录单条节点入口被拒记录（向后兼容旧签名）。
func RecordNodeGuardHit(ipStr, uuidStr string, port int) {
	RecordNodeGuardHitDetailed(ipStr, uuidStr, port, 0, "", "")
}

// RecordNodeGuardHitDetailed 记录带目标节点/监听端口/协议/原因的详细探测记录。
func RecordNodeGuardHitDetailed(ipStr, uuidStr string, dstPort int, nodeID int, protocol string, reason string) {
	ipStr = strings.TrimSpace(ipStr)
	if !IsPublicIP(ipStr) {
		return
	}
	ngMu.Lock()
	if len(ngBuf) < maxNodeGuardBuf {
		ngBuf = append(ngBuf, machine.NodeGuardHit{
			IP:       ipStr,
			UUID:     strings.ToLower(strings.TrimSpace(uuidStr)),
			Port:     dstPort,
			DstPort:  dstPort,
			NodeID:   nodeID,
			Protocol: strings.ToLower(strings.TrimSpace(protocol)),
			Reason:   strings.TrimSpace(reason),
			Ts:       time.Now().Unix(),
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

// lookupLocalPortByRemote 在 Linux 下通过 /proc/net/tcp(6) 按远端 IP:Port 反查本机真实监听端口。
func lookupLocalPortByRemote(ipStr string, remotePort int) int {
	if runtime.GOOS != "linux" || remotePort <= 0 || remotePort > 65535 {
		return 0
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return 0
	}
	addr = addr.Unmap()
	portHex := fmt.Sprintf("%04X", remotePort)

	if addr.Is4() {
		b4 := addr.As4()
		// /proc/net/tcp stores IPv4 in little-endian 32-bit word
		targetV4 := fmt.Sprintf("%02X%02X%02X%02X:%s", b4[3], b4[2], b4[1], b4[0], portHex)
		if p := scanProcNet("/proc/net/tcp", targetV4); p > 0 {
			return p
		}
		// Dual-stack [::] socket shows IPv4-mapped IPv6 in /proc/net/tcp6
		targetV4Mapped := fmt.Sprintf("0000000000000000FFFF0000%02X%02X%02X%02X:%s", b4[3], b4[2], b4[1], b4[0], portHex)
		return scanProcNet("/proc/net/tcp6", targetV4Mapped)
	}
	b16 := addr.As16()
	var buf [16]byte
	// Each 32-bit word in /proc/net/tcp6 is little-endian on x86_64/arm64
	for w := 0; w < 4; w++ {
		buf[w*4+0] = b16[w*4+3]
		buf[w*4+1] = b16[w*4+2]
		buf[w*4+2] = b16[w*4+1]
		buf[w*4+3] = b16[w*4+0]
	}
	targetV6 := strings.ToUpper(hex.EncodeToString(buf[:])) + ":" + portHex
	return scanProcNet("/proc/net/tcp6", targetV6)
}

func scanProcNet(path, targetRemote string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		line := sc.Text()
		if !strings.Contains(line, targetRemote) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[2] != targetRemote {
			continue
		}
		localParts := strings.Split(fields[1], ":")
		if len(localParts) == 2 {
			if p, err := strconv.ParseInt(localParts[1], 16, 32); err == nil && p > 0 && p <= 65535 {
				return int(p)
			}
		}
	}
	return 0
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
