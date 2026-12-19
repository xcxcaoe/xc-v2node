package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/machine"
	"github.com/wyx2685/v2node/node"
)

func TestMostVerbose(t *testing.T) {
	for want, levels := range map[string][]string{
		"info":    nil,
		"debug":   {"error", "debug", "info"},
		"warning": {"none", "warning", ""},
		"error":   {"none", "error"},
		"none":    {"none"},
	} {
		if got := mostVerbose(levels); got != want {
			t.Errorf("mostVerbose(%v) = %q，应为 %q", levels, got, want)
		}
	}
}

func TestConflictMsg(t *testing.T) {
	p := node.Port{Port: 443}
	it := item{owner: 1, cfg: conf.NodeConfig{APIHost: "https://b.com", NodeID: 5}}
	if got := conflictMsg(it, p, portUse{owner: 1, nodeID: 3}); got != "端口 443/TCP 与本面板节点 #3 冲突，已跳过" {
		t.Errorf("同面板: %q", got)
	}
	if got := conflictMsg(it, p, portUse{owner: -1, nodeID: 3}); got != "端口 443/TCP 已被本机配置文件中的节点占用，已跳过" {
		t.Errorf("配置文件: %q", got)
	}
	got := conflictMsg(it, p, portUse{owner: 0, nodeID: 3})
	if got != "端口 443/TCP 已被本机其它面板的节点占用，已跳过" || strings.Contains(got, "#3") {
		t.Errorf("其它面板不应透露其节点或地址: %q", got)
	}
}

func TestCollectManagedItemsPanelPriorityAndSkipsSamePanelLegacy(t *testing.T) {
	ps := []*panelState{
		{
			client: &machine.Client{Cred: &machine.Credential{Panel: "https://nskan.com", Token: "tok", MachineID: 2}},
			cfg: &machine.Config{
				LogLevel: "info",
				Nodes:    []machine.NodeConfig{{NodeID: 111}},
			},
		},
	}
	fileCfg := &conf.Conf{
		LogConfig: conf.LogConfig{Level: "info"},
		NodeConfigs: []conf.NodeConfig{
			{APIHost: "https://nskan.com/", NodeID: 109, Key: "old"},
			{APIHost: "https://other-panel.example", NodeID: 201, Key: "other"},
		},
	}
	items, _, skipped := collectManagedItems(ps, fileCfg)
	if len(skipped) != 1 || !strings.Contains(skipped[0], "#109") {
		t.Fatalf("expected same-panel legacy node #109 skipped, got %v", skipped)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 items (panel #111 first, other static #201 second), got %d", len(items))
	}
	if items[0].owner != 0 || items[0].cfg.NodeID != 111 {
		t.Fatalf("panel node #111 must come first, got owner=%d node=%d", items[0].owner, items[0].cfg.NodeID)
	}
	if items[1].owner != -1 || items[1].cfg.NodeID != 201 {
		t.Fatalf("other-panel static node #201 must come after panel nodes, got owner=%d node=%d", items[1].owner, items[1].cfg.NodeID)
	}
}

func TestArchiveConflictingStaticConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	content := `{"Log":{"Level":"info"},"Nodes":[{"ApiHost":"https://nskan.com","NodeID":109,"ApiKey":"k"}]}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	msg := archiveConflictingStaticConfig(cfgPath, "https://nskan.com/")
	if !strings.Contains(msg, "已自动归档") {
		t.Fatalf("expected archive message, got %q", msg)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("legacy config.json should have been archived away")
	}
}
