package security

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	managedPortsStatePath = "/etc/v2node/managed_ports.json"
	ufwAutoComment        = "xc-v2node-auto"
	hopNatChain           = "XC_V2NODE_HOP"
)

// NodePortInput 描述单个在运行节点的协议与端口信息，用于按协议精准自动放行防火墙。
type NodePortInput struct {
	Protocol   string // hysteria2, tuic, shadowsocks, trojan, vless, vmess, anytls
	Network    string // tcp, ws, grpc, kcp, quic, xhttp...
	ServerPort int    // 节点实际监听端口
	HopPorts   string // 可选：Hysteria2 端口跳跃区间，如 "20001-23001" 或 "20001-23001,25000"
}

// PortRule 描述一条规范化的防火墙端口放行规则（单端口或端口区间）。
type PortRule struct {
	Proto string `json:"proto"` // "tcp" or "udp"
	Start int    `json:"start"`
	End   int    `json:"end"`
}

func (r PortRule) UfwSpec() string {
	if r.End > r.Start {
		return fmt.Sprintf("%d:%d/%s", r.Start, r.End, r.Proto)
	}
	return fmt.Sprintf("%d/%s", r.Start, r.Proto)
}

func (r PortRule) FirewalldSpec() string {
	if r.End > r.Start {
		return fmt.Sprintf("%d-%d/%s", r.Start, r.End, r.Proto)
	}
	return fmt.Sprintf("%d/%s", r.Start, r.Proto)
}

func (r PortRule) Key() string {
	return fmt.Sprintf("%s:%d-%d", r.Proto, r.Start, r.End)
}

// HopRedirectRule 描述 Hysteria2 端口跳跃 NAT REDIRECT 规则。
type HopRedirectRule struct {
	Start      int `json:"start"`
	End        int `json:"end"`
	ListenPort int `json:"listen_port"`
}

type managedPortsState struct {
	Rules []PortRule `json:"rules"`
}

var portFwMu sync.Mutex
var lastPortFwDigest string

// ComputeDesiredPortRules 根据各节点真实代理协议与传输层计算精确的防火墙放行规则及端口跳跃转发规则。
// - hysteria2 / tuic / mKCP / QUIC -> 仅 UDP（含跳跃端口区间 + NAT REDIRECT）
// - shadowsocks -> TCP + UDP
// - trojan / vless / vmess / anytls -> 仅 TCP
func ComputeDesiredPortRules(inputs []NodePortInput, extraTCPPorts []int) ([]PortRule, []HopRedirectRule) {
	seenRule := make(map[string]struct{})
	seenHop := make(map[string]struct{})
	var rules []PortRule
	var hops []HopRedirectRule

	addRule := func(proto string, start, end int) {
		if proto != "tcp" && proto != "udp" {
			return
		}
		if start < 1 || start > 65535 {
			return
		}
		if end < start {
			end = start
		}
		if end > 65535 {
			end = 65535
		}
		r := PortRule{Proto: proto, Start: start, End: end}
		k := r.Key()
		if _, ok := seenRule[k]; ok {
			return
		}
		seenRule[k] = struct{}{}
		rules = append(rules, r)
	}

	for _, in := range inputs {
		if in.ServerPort < 1 || in.ServerPort > 65535 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(in.Protocol))
		netw := strings.ToLower(strings.TrimSpace(in.Network))

		switch proto {
		case "hysteria2", "hysteria", "tuic":
			addRule("udp", in.ServerPort, in.ServerPort)
			if proto == "hysteria2" || proto == "hysteria" {
				for _, seg := range strings.Split(in.HopPorts, ",") {
					seg = strings.TrimSpace(seg)
					if seg == "" {
						continue
					}
					if strings.Contains(seg, "-") {
						parts := strings.SplitN(seg, "-", 2)
						lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
						hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
						if err1 == nil && err2 == nil && lo >= 1 && hi >= 1 && lo <= 65535 && hi <= 65535 {
							if hi < lo {
								lo, hi = hi, lo
							}
							addRule("udp", lo, hi)
							if !(lo == in.ServerPort && hi == in.ServerPort) {
								hk := fmt.Sprintf("%d-%d->%d", lo, hi, in.ServerPort)
								if _, ok := seenHop[hk]; !ok {
									seenHop[hk] = struct{}{}
									hops = append(hops, HopRedirectRule{Start: lo, End: hi, ListenPort: in.ServerPort})
								}
							}
						}
					} else if p, err := strconv.Atoi(seg); err == nil && p >= 1 && p <= 65535 {
						addRule("udp", p, p)
						if p != in.ServerPort {
							hk := fmt.Sprintf("%d-%d->%d", p, p, in.ServerPort)
							if _, ok := seenHop[hk]; !ok {
								seenHop[hk] = struct{}{}
								hops = append(hops, HopRedirectRule{Start: p, End: p, ListenPort: in.ServerPort})
							}
						}
					}
				}
			}
		case "shadowsocks":
			addRule("tcp", in.ServerPort, in.ServerPort)
			addRule("udp", in.ServerPort, in.ServerPort)
		default:
			if netw == "kcp" || netw == "quic" {
				addRule("udp", in.ServerPort, in.ServerPort)
			} else {
				addRule("tcp", in.ServerPort, in.ServerPort)
			}
		}
	}

	for _, pt := range extraTCPPorts {
		if pt >= 1 && pt <= 65535 && pt != 22 {
			addRule("tcp", pt, pt)
		}
	}

	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Proto != rules[j].Proto {
			return rules[i].Proto < rules[j].Proto
		}
		if rules[i].Start != rules[j].Start {
			return rules[i].Start < rules[j].Start
		}
		return rules[i].End < rules[j].End
	})
	sort.Slice(hops, func(i, j int) bool {
		if hops[i].Start != hops[j].Start {
			return hops[i].Start < hops[j].Start
		}
		if hops[i].End != hops[j].End {
			return hops[i].End < hops[j].End
		}
		return hops[i].ListenPort < hops[j].ListenPort
	})
	return rules, hops
}

// SyncNodeFirewallPorts 在 Linux 上按运行中节点的协议需求自动同步本机防火墙放行规则（ufw / firewalld）
// 及 Hysteria2 端口跳跃 NAT 规则；仅托管增删 xc-v2node 自己创建过的规则，绝不动管理员手工规则。
func SyncNodeFirewallPorts(inputs []NodePortInput, extraTCPPorts []int) {
	if runtime.GOOS != "linux" {
		return
	}
	rules, hops := ComputeDesiredPortRules(inputs, extraTCPPorts)

	h := sha256.New()
	for _, r := range rules {
		h.Write([]byte(r.Key()))
		h.Write([]byte{';'})
	}
	h.Write([]byte{'|'})
	for _, hp := range hops {
		fmt.Fprintf(h, "%d-%d->%d;", hp.Start, hp.End, hp.ListenPort)
	}
	digest := hex.EncodeToString(h.Sum(nil))

	portFwMu.Lock()
	defer portFwMu.Unlock()
	if digest == lastPortFwDigest && digest != "" {
		return
	}

	prev := loadManagedPortState()
	prevMap := make(map[string]PortRule, len(prev))
	for _, r := range prev {
		prevMap[r.Key()] = r
	}
	wantMap := make(map[string]PortRule, len(rules))
	for _, r := range rules {
		wantMap[r.Key()] = r
	}

	var toAdd, toDel []PortRule
	for k, r := range wantMap {
		if _, ok := prevMap[k]; !ok {
			toAdd = append(toAdd, r)
		}
	}
	for k, r := range prevMap {
		if _, ok := wantMap[k]; !ok {
			toDel = append(toDel, r)
		}
	}

	fwUsed := ""
	if isUfwActive() {
		fwUsed = "ufw"
		syncUfwPorts(rules, toDel)
	} else if isFirewalldActive() {
		fwUsed = "firewalld"
		syncFirewalldPorts(rules, toDel)
	}

	// 无论是否启用 ufw/firewalld，只要有 Hysteria2 端口跳跃配置，均自动维护 NAT REDIRECT 独立链
	syncHopNatChain(hops)

	saveManagedPortState(rules)
	lastPortFwDigest = digest

	if fwUsed != "" && (len(toAdd) > 0 || len(toDel) > 0 || len(rules) > 0) {
		specs := make([]string, 0, len(rules))
		for _, r := range rules {
			specs = append(specs, r.UfwSpec())
		}
		log.Infof("节点防火墙端口已按协议自动同步（%s）：当前托管放行 [%s]，新增 %d 条，清理旧规则 %d 条",
			fwUsed, strings.Join(specs, ", "), len(toAdd), len(toDel))
	} else if len(hops) > 0 {
		log.Infof("Hysteria2 端口跳跃 NAT 规则已自动同步：%d 组", len(hops))
	}
}

func loadManagedPortState() []PortRule {
	b, err := os.ReadFile(managedPortsStatePath)
	if err != nil {
		return nil
	}
	var st managedPortsState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil
	}
	return st.Rules
}

func saveManagedPortState(rules []PortRule) {
	_ = os.MkdirAll(filepath.Dir(managedPortsStatePath), 0o700)
	b, err := json.MarshalIndent(managedPortsState{Rules: rules}, "", "  ")
	if err != nil {
		return
	}
	tmp := managedPortsStatePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, managedPortsStatePath)
	}
}

func runCmdTimeout(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

func isUfwActive() bool {
	if _, err := exec.LookPath("ufw"); err != nil {
		return false
	}
	out, err := runCmdTimeout(3*time.Second, "ufw", "status")
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(out), "status: active")
}

func syncUfwPorts(want []PortRule, toDel []PortRule) {
	changed := false
	// 先确保所有期望端口已放行（幂等，ufw 对已存在端口不会重复叠加）
	for _, r := range want {
		if _, err := runCmdTimeout(4*time.Second, "ufw", "allow", r.UfwSpec(), "comment", ufwAutoComment); err != nil {
			log.WithField("err", err).Warnf("ufw 自动放行 %s 失败", r.UfwSpec())
		} else {
			changed = true
		}
	}
	// 仅撤回此前由 xc-v2node 托管过、且现在不再需要的旧端口
	for _, r := range toDel {
		if _, err := runCmdTimeout(4*time.Second, "ufw", "delete", "allow", r.UfwSpec()); err != nil {
			log.WithField("err", err).Debugf("ufw 清理旧托管端口 %s 跳过", r.UfwSpec())
		} else {
			changed = true
		}
	}
	if changed {
		_, _ = runCmdTimeout(4*time.Second, "ufw", "reload")
	}
}

func isFirewalldActive() bool {
	if _, err := exec.LookPath("firewall-cmd"); err != nil {
		return false
	}
	out, err := runCmdTimeout(3*time.Second, "firewall-cmd", "--state")
	return err == nil && strings.Contains(strings.ToLower(out), "running")
}

func syncFirewalldPorts(want []PortRule, toDel []PortRule) {
	changed := false
	for _, r := range want {
		if _, err := runCmdTimeout(4*time.Second, "firewall-cmd", "--permanent", "--add-port="+r.FirewalldSpec()); err != nil {
			log.WithField("err", err).Warnf("firewalld 自动放行 %s 失败", r.FirewalldSpec())
		} else {
			changed = true
		}
	}
	for _, r := range toDel {
		if _, err := runCmdTimeout(4*time.Second, "firewall-cmd", "--permanent", "--remove-port="+r.FirewalldSpec()); err != nil {
			log.WithField("err", err).Debugf("firewalld 清理旧托管端口 %s 跳过", r.FirewalldSpec())
		} else {
			changed = true
		}
	}
	if changed {
		_, _ = runCmdTimeout(5*time.Second, "firewall-cmd", "--reload")
	}
}

func syncHopNatChain(hops []HopRedirectRule) {
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		if len(hops) == 0 {
			// 无跳跃需求时仅清理独立链（若存在）
			if _, err := runCmdTimeout(3*time.Second, bin, "-t", "nat", "-L", hopNatChain, "-n"); err == nil {
				_, _ = runCmdTimeout(3*time.Second, bin, "-t", "nat", "-F", hopNatChain)
			}
			continue
		}
		_, _ = runCmdTimeout(3*time.Second, bin, "-t", "nat", "-N", hopNatChain)
		_, _ = runCmdTimeout(3*time.Second, bin, "-t", "nat", "-F", hopNatChain)
		for _, hp := range hops {
			dport := strconv.Itoa(hp.Start)
			if hp.End > hp.Start {
				dport = fmt.Sprintf("%d:%d", hp.Start, hp.End)
			}
			_, _ = runCmdTimeout(3*time.Second, bin, "-t", "nat", "-A", hopNatChain,
				"-p", "udp", "--dport", dport, "-j", "REDIRECT", "--to-ports", strconv.Itoa(hp.ListenPort))
		}
		if _, err := runCmdTimeout(3*time.Second, bin, "-t", "nat", "-C", "PREROUTING", "-j", hopNatChain); err != nil {
			_, _ = runCmdTimeout(3*time.Second, bin, "-t", "nat", "-I", "PREROUTING", "1", "-j", hopNatChain)
		}
	}
}
