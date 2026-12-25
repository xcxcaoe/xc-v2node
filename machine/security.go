package machine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// HoneypotConfig 面板下发的节点机蜜罐与 NodeGuard 配置。
type HoneypotConfig struct {
	Enabled          bool     `json:"enabled"`
	NodeGuardEnabled bool     `json:"nodeguard_enabled"`
	SSHWatch         bool     `json:"ssh_watch"`
	TCPPorts         []int    `json:"tcp_ports"`
	ExcludeIPs       []string `json:"exclude_ips"`
	BlockIPs         []string `json:"block_ips,omitempty"`
	PoisonedUUIDs    []string `json:"poisoned_uuids,omitempty"`
	BlockAction      string   `json:"block_action,omitempty"`
	TarpitSeconds    int      `json:"tarpit_seconds,omitempty"`
}

// NodeGuardHit 节点入口被拒连接（无效 UUID 爆破探测）记录。
type NodeGuardHit struct {
	IP       string `json:"ip"`
	UUID     string `json:"uuid"`
	Port     int    `json:"port"`
	NodeID   int    `json:"node_id,omitempty"`
	DstPort  int    `json:"dst_port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Ts       int64  `json:"ts"`
}

// HoneypotEvent 蜜罐探测事件（SSH 爆破 / 诱饵 TCP 端口扫描）。
type HoneypotEvent struct {
	IP         string `json:"ip"`
	Kind       string `json:"kind"`
	PathOrPort string `json:"path_or_port"`
	UA         string `json:"ua,omitempty"`
}

// ReportNodeGuard 上报节点入口被拒的未知连接批次。
func (c *Client) ReportNodeGuard(ctx context.Context, hits []NodeGuardHit) error {
	if len(hits) == 0 {
		return nil
	}
	body, err := json.Marshal(map[string]any{"hits": hits})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Cred.Panel+"/api/v2/server/machine/nodeguard", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Cred.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("nodeguard 上报返回 %d", resp.StatusCode)
	}
	return nil
}

// ReportHoneypot 上报蜜罐探测事件批次。
func (c *Client) ReportHoneypot(ctx context.Context, events []HoneypotEvent) error {
	if len(events) == 0 {
		return nil
	}
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Cred.Panel+"/api/v2/server/machine/honeypot", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Cred.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("honeypot 上报返回 %d", resp.StatusCode)
	}
	return nil
}
