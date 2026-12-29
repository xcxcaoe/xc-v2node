package node

import (
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
)

func TestOnlineDeviceRelease_EmitsEmptySlotAfterDisconnect(t *testing.T) {
	c := &Controller{}

	// 周期 1：用户 10 与用户 20 在线
	payload1, active1 := c.buildOnlineReportPayload([]panel.OnlineUser{
		{UID: 10, IP: "1.2.3.4"},
		{UID: 20, IP: "5.6.7.8"},
	})
	if len(payload1) != 2 || len(payload1[10]) != 1 || len(payload1[20]) != 1 {
		t.Fatalf("unexpected cycle1 payload: %#v", payload1)
	}
	c.commitReportedOnlineUIDs(active1)

	// 周期 2：用户 20 离线，仅剩用户 10 在线 -> 必须主动为 20 发送空数组 [] 释放槽位
	payload2, active2 := c.buildOnlineReportPayload([]panel.OnlineUser{
		{UID: 10, IP: "1.2.3.4"},
	})
	if ips, ok := payload2[20]; !ok || len(ips) != 0 {
		t.Fatalf("expected empty release slice for offline uid 20, got ok=%v ips=%#v", ok, ips)
	}
	if len(payload2[10]) != 1 {
		t.Fatalf("expected active uid 10 preserved, got %#v", payload2[10])
	}

	// 模拟本次上报失败（不调用 commit）-> 下周期必须继续携带 uid 20 的空数组重试
	payloadRetry, _ := c.buildOnlineReportPayload([]panel.OnlineUser{
		{UID: 10, IP: "1.2.3.4"},
	})
	if ips, ok := payloadRetry[20]; !ok || len(ips) != 0 {
		t.Fatalf("expected retry empty slice for uid 20 after failed report, got %#v", payloadRetry)
	}

	// 面板确认成功后 commit -> 周期 3 所有用户均离线，只释放剩下的 uid 10（不再重复发已释清的 20）
	c.commitReportedOnlineUIDs(active2)
	payload3, active3 := c.buildOnlineReportPayload(nil)
	if len(payload3) != 1 {
		t.Fatalf("expected only uid 10 to be released in cycle3, got %#v", payload3)
	}
	if ips, ok := payload3[10]; !ok || len(ips) != 0 {
		t.Fatalf("expected empty release slice for uid 10, got %#v", payload3)
	}
	c.commitReportedOnlineUIDs(active3)

	// 周期 4 仍无用户在线 -> payload 为空，不再多余请求面板
	payload4, _ := c.buildOnlineReportPayload(nil)
	if len(payload4) != 0 {
		t.Fatalf("expected empty payload when nothing online or pending release, got %#v", payload4)
	}
}
