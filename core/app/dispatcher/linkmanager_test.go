package dispatcher

import (
	"io"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/format"
	"github.com/wyx2685/v2node/limiter"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/pipe"
)

func TestLinkManagerClosesBidirectionalPipesAndBlocksPostCloseAdd(t *testing.T) {
	upR, upW := pipe.New()
	dnR, dnW := pipe.New()

	lm := &LinkManager{links: make(map[*ManagedWriter]managedLinkEndpoints)}
	mw := &ManagedWriter{writer: upW, manager: lm}
	if !lm.AddLink(mw, upR, []buf.Writer{dnW}, dnR) {
		t.Fatalf("expected AddLink to succeed while open")
	}

	lm.CloseAll()

	// 验证上行与下行两侧写端全部已关闭
	b1 := buf.New()
	_, _ = b1.Write([]byte("ping"))
	if err := upW.WriteMultiBuffer(buf.MultiBuffer{b1}); err == nil {
		t.Fatalf("expected uplink writer closed after CloseAll")
	}
	b2 := buf.New()
	_, _ = b2.Write([]byte("pong"))
	if err := dnW.WriteMultiBuffer(buf.MultiBuffer{b2}); err == nil {
		t.Fatalf("expected downlink writer closed after CloseAll")
	}

	// 验证 CloseAll 之后无法再 AddLink（防止并发逃逸建连）
	_, upW2 := pipe.New()
	if lm.AddLink(&ManagedWriter{writer: upW2, manager: lm}, nil, nil) {
		t.Fatalf("expected AddLink to fail after CloseAll")
	}
}

func TestQuotaGuardWriterCutsStreamAtExactQuota(t *testing.T) {
	limiter.Init()
	tag := "trojan:88"
	u := panel.UserInfo{Id: 55, Uuid: "u-55", QuotaBytes: 10}
	l := limiter.AddLimiter("trojan", tag, []panel.UserInfo{u}, map[int]int{})
	defer limiter.DeleteLimiter(tag)

	_, info, rej := l.CheckLimitWithUser(format.UserTag(tag, u.Uuid), "8.8.8.8", true)
	if rej || info == nil {
		t.Fatalf("expected allowed")
	}

	r, w := pipe.New()
	defer r.Interrupt()
	qw := &QuotaGuardWriter{Writer: w, Limit: l, User: info}

	b1 := buf.New()
	_, _ = b1.Write([]byte("123456")) // 6 bytes < 10
	if err := qw.WriteMultiBuffer(buf.MultiBuffer{b1}); err != nil {
		t.Fatalf("first write should succeed, got %v", err)
	}

	b2 := buf.New()
	_, _ = b2.Write([]byte("7890")) // +4 bytes == 10 => immediate EOF
	if err := qw.WriteMultiBuffer(buf.MultiBuffer{b2}); err != io.EOF {
		t.Fatalf("expected io.EOF at exact quota, got %v", err)
	}
}
