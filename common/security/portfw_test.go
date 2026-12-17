package security

import "testing"

func TestComputeDesiredPortRulesByProtocol(t *testing.T) {
	rules, hops := ComputeDesiredPortRules([]NodePortInput{
		{Protocol: "hysteria2", Network: "tcp", ServerPort: 23221, HopPorts: "23221"},
		{Protocol: "hysteria2", Network: "tcp", ServerPort: 31001, HopPorts: "31001-35001"},
		{Protocol: "tuic", Network: "tcp", ServerPort: 24001},
		{Protocol: "trojan", Network: "tcp", ServerPort: 36879},
		{Protocol: "vless", Network: "xhttp", ServerPort: 44301},
		{Protocol: "vmess", Network: "ws", ServerPort: 44302},
		{Protocol: "anytls", Network: "tcp", ServerPort: 44303},
		{Protocol: "shadowsocks", Network: "tcp", ServerPort: 44304},
	}, []int{2222, 22}) // 22 must be skipped

	got := map[string]bool{}
	for _, r := range rules {
		got[r.UfwSpec()] = true
	}

	mustHave := []string{
		"23221/udp",
		"31001/udp",
		"31001:35001/udp",
		"24001/udp",
		"36879/tcp",
		"44301/tcp",
		"44302/tcp",
		"44303/tcp",
		"44304/tcp",
		"44304/udp",
		"2222/tcp",
	}
	for _, want := range mustHave {
		if !got[want] {
			t.Fatalf("expected rule %s not found, got=%v", want, got)
		}
	}

	mustNotHave := []string{
		"23221/tcp",
		"31001/tcp",
		"24001/tcp",
		"36879/udp",
		"44301/udp",
		"44302/udp",
		"44303/udp",
		"22/tcp",
	}
	for _, bad := range mustNotHave {
		if got[bad] {
			t.Fatalf("unexpected redundant protocol rule %s found, got=%v", bad, got)
		}
	}

	if len(hops) != 1 || hops[0].Start != 31001 || hops[0].End != 35001 || hops[0].ListenPort != 31001 {
		t.Fatalf("unexpected hop redirects: %+v", hops)
	}
}
