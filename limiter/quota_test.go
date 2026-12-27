package limiter

import (
	"sync/atomic"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/format"
)

func TestLocalQuotaAndExpiryCircuitBreaker(t *testing.T) {
	Init()
	tag := "vless:999"
	u1 := panel.UserInfo{Id: 101, Uuid: "uuid-101", QuotaBytes: 1000}
	u2 := panel.UserInfo{Id: 102, Uuid: "uuid-102", ExpiredAt: time.Now().Unix() - 1}
	l := AddLimiter("vless", tag, []panel.UserInfo{u1, u2}, map[int]int{})
	defer DeleteLimiter(tag)

	var kickedUID atomic.Int64
	kickedCh := make(chan string, 4)
	l.SetQuotaHandler(func(uid int, uuid string, reason string) {
		kickedUID.Store(int64(uid))
		kickedCh <- reason
	})

	// 1. u1 未超限前放行，累计达到 1000 字节那一刻立刻触发熔断回调且只触发一次
	_, info1, reject := l.CheckLimitWithUser(format.UserTag(tag, u1.Uuid), "1.2.3.4", true)
	if reject || info1 == nil {
		t.Fatalf("expected u1 allowed initially")
	}
	if l.RecordTraffic(info1, 600) {
		t.Fatalf("600 < 1000 should not exceed")
	}
	if !l.RecordTraffic(info1, 400) {
		t.Fatalf("600+400 == 1000 should exceed immediately")
	}
	select {
	case reason := <-kickedCh:
		if reason != "quota_exceeded" || kickedUID.Load() != 101 {
			t.Fatalf("unexpected kick callback: uid=%d reason=%s", kickedUID.Load(), reason)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for quota exceeded callback")
	}
	// 熔断后再次建连必须直接拒绝
	if _, _, rej := l.CheckLimitWithUser(format.UserTag(tag, u1.Uuid), "1.2.3.4", true); !rej {
		t.Fatalf("expected rejected after quota exceeded")
	}

	// 2. 面板下发新配额（模拟续费/充值恢复为 0 不限本地配额）必须自动解除熔断
	l.UpdateUser(tag, nil, nil, []panel.UserInfo{{Id: 101, Uuid: "uuid-101", QuotaBytes: 0}})
	if _, _, rej := l.CheckLimitWithUser(format.UserTag(tag, u1.Uuid), "1.2.3.4", true); rej {
		t.Fatalf("expected restored after quota reset to 0")
	}

	// 3. u2 已到达到期时间戳，建连立刻拒绝并被 CollectExpiredUsers 扫出
	if _, _, rej := l.CheckLimitWithUser(format.UserTag(tag, u2.Uuid), "1.2.3.4", true); !rej {
		t.Fatalf("expected expired user u2 rejected immediately")
	}
	expired := l.CollectExpiredUsers(time.Now().Unix())
	if len(expired) != 1 || expired[0].Id != 102 {
		t.Fatalf("expected expired user 102 collected, got %+v", expired)
	}
}
