package security

import (
	"testing"
)

func TestParseKernelBlockLogLine(t *testing.T) {
	cases := []struct {
		name     string
		line     string
		wantOK   bool
		wantIP   string
		wantPro  string
		wantPort int
	}{
		{
			name:     "ipv4_tcp",
			line:     "Dec 17 14:55:01 vps kernel: XC_NG_BLK IN=eth0 OUT= MAC=aa:bb SRC=185.220.101.45 DST=160.187.0.30 LEN=60 TOS=0x00 TTL=54 ID=1234 DF PROTO=TCP SPT=51234 DPT=36879 WINDOW=64240 SYN",
			wantOK:   true,
			wantIP:   "185.220.101.45",
			wantPro:  "TCP",
			wantPort: 36879,
		},
		{
			name:     "ipv4_udp_hy2",
			line:     "[12345.678] XC_NG_BLK IN=ens3 OUT= SRC=45.83.220.11 DST=160.187.0.30 LEN=1200 PROTO=UDP SPT=49001 DPT=23221 LEN=1180",
			wantOK:   true,
			wantIP:   "45.83.220.11",
			wantPro:  "UDP",
			wantPort: 23221,
		},
		{
			name:     "ipv6_tcp",
			line:     "XC_NG_BLK IN=eth0 OUT= SRC=2606:4700:4700:0000:0000:0000:0000:1111 DST=2001:db8::1 LEN=80 PROTO=TCP SPT=44321 DPT=443 SYN",
			wantOK:   true,
			wantIP:   "2606:4700:4700::1111",
			wantPro:  "TCP",
			wantPort: 443,
		},
		{
			name:   "private_ip_ignored",
			line:   "XC_NG_BLK IN=eth0 OUT= SRC=192.168.1.10 DST=10.0.0.1 PROTO=TCP SPT=1111 DPT=443",
			wantOK: false,
		},
		{
			name:   "unrelated_kernel_log",
			line:   "Dec 17 14:55:01 vps kernel: eth0: link up",
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, proto, port, ok := ParseKernelBlockLogLine(tc.line)
			if ok != tc.wantOK {
				t.Fatalf("ok=%v want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if ip != tc.wantIP || proto != tc.wantPro || port != tc.wantPort {
				t.Fatalf("got (%s, %s, %d) want (%s, %s, %d)", ip, proto, port, tc.wantIP, tc.wantPro, tc.wantPort)
			}
		})
	}
}

func TestBlockEventMonitorAggregation(t *testing.T) {
	m := &BlockEventMonitor{events: make(map[string]*BlockLogEvent)}
	m.Record("185.220.101.45", "UDP", 23221, 1000)
	m.Record("185.220.101.45", "UDP", 23221, 1015)
	m.Record("185.220.101.45", "TCP", 36879, 1020)

	got := m.Drain()
	if len(got) != 2 {
		t.Fatalf("len=%d want 2", len(got))
	}
	if again := m.Drain(); len(again) != 0 {
		t.Fatalf("drain not empty: %d", len(again))
	}
	foundUDP := false
	for _, ev := range got {
		if ev.Proto == "UDP" && ev.DstPort == 23221 {
			foundUDP = true
			if ev.Count != 2 || ev.FirstTs != 1000 || ev.LastTs != 1015 {
				t.Fatalf("unexpected udp agg: %+v", ev)
			}
		}
	}
	if !foundUDP {
		t.Fatalf("missing aggregated UDP event: %+v", got)
	}
}
