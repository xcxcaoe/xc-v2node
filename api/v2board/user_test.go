package panel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-resty/resty/v2"
)

func TestGetUserListDistinguishesEmptyFrom304(t *testing.T) {
	var mode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "empty":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"empty-etag"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"users":[]}`))
		case "304":
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"one-etag"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"users":[{"id":7,"uuid":"11111111-2222-3333-4444-555555555555"}]}`))
		}
	}))
	defer srv.Close()

	c := &Client{client: resty.New().SetBaseURL(srv.URL)}

	mode = "one"
	u1, err := c.GetUserList(context.Background())
	if err != nil || len(u1) != 1 {
		t.Fatalf("expected 1 user, got len=%d err=%v", len(u1), err)
	}

	// 304 Not Modified 必须返回 nil（表示列表无变化）
	mode = "304"
	u304, err := c.GetUserList(context.Background())
	if err != nil || u304 != nil {
		t.Fatalf("expected nil on 304, got %#v err=%v", u304, err)
	}

	// 200 OK {"users":[]} 必须返回非 nil 空切片，确保最后 1 位被静默投毒/用完流量用户能被 DelUsers 踢除
	mode = "empty"
	uEmpty, err := c.GetUserList(context.Background())
	if err != nil {
		t.Fatalf("unexpected error on empty users: %v", err)
	}
	if uEmpty == nil || len(uEmpty) != 0 {
		t.Fatalf("expected non-nil empty slice on 200 empty users, got %#v", uEmpty)
	}
}
