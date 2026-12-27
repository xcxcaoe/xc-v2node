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

func TestReportUserTrafficParsesKickUsersAndQuotaFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/user":
			w.Header().Set("ETag", `"q-etag"`)
			_, _ = w.Write([]byte(`{"users":[{"id":42,"uuid":"u-42","quota_bytes":1048576,"expired_at":1800000000}]}`))
		case "/api/v1/server/UniProxy/push":
			_, _ = w.Write([]byte(`{"data":true,"kick_users":[42,99],"kick_uuids":["u-42"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := &Client{client: resty.New().SetBaseURL(srv.URL)}
	users, err := c.GetUserList(context.Background())
	if err != nil || len(users) != 1 {
		t.Fatalf("unexpected GetUserList result: len=%d err=%v", len(users), err)
	}
	if users[0].QuotaBytes != 1048576 || users[0].ExpiredAt != 1800000000 {
		t.Fatalf("quota/expired fields not decoded: %+v", users[0])
	}

	resp, err := c.ReportUserTraffic(context.Background(), []UserTraffic{{UID: 42, Upload: 100, Download: 200}})
	if err != nil {
		t.Fatalf("ReportUserTraffic err: %v", err)
	}
	if len(resp.KickUsers) != 2 || resp.KickUsers[0] != 42 || len(resp.KickUuids) != 1 || resp.KickUuids[0] != "u-42" {
		t.Fatalf("unexpected kick response: %+v", resp)
	}
}
