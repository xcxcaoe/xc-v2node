package panel

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"encoding/json/jsontext"
	"encoding/json/v2"

	"github.com/vmihailenco/msgpack/v5"
)

type OnlineUser struct {
	UID int
	IP  string
}

type UserInfo struct {
	Id          int    `json:"id" msgpack:"id"`
	Uuid        string `json:"uuid" msgpack:"uuid"`
	SpeedLimit  int    `json:"speed_limit" msgpack:"speed_limit"`
	DeviceLimit int    `json:"device_limit" msgpack:"device_limit"`
	// QuotaBytes 临近流量耗尽时面板按本节点倍率折算的本地原始字节上限（0 表示大余额不限本地熔断）
	QuotaBytes int64 `json:"quota_bytes,omitempty" msgpack:"quota_bytes,omitempty"`
	// ExpiredAt 临近到期时面板下发的 Unix 秒级到期时间戳（0 表示未临期或永不过期）
	ExpiredAt int64 `json:"expired_at,omitempty" msgpack:"expired_at,omitempty"`
}

type UserListBody struct {
	Users []UserInfo `json:"users" msgpack:"users"`
}

type AliveMap struct {
	Alive map[int]int `json:"alive"`
}

// PushTrafficResponse 面板 /UniProxy/push 响应体，兼容旧面板仅返回 {"data": true}，
// 新面板在检测到某用户流量耗尽/到期/封禁/风控停权时会随响应立即回推 kick_users / kick_uuids。
type PushTrafficResponse struct {
	Data      bool     `json:"data"`
	KickUsers []int    `json:"kick_users,omitempty"`
	KickUuids []string `json:"kick_uuids,omitempty"`
}

// GetUserList will pull user from v2board
func (c *Client) GetUserList(ctx context.Context) ([]UserInfo, error) {
	const path = "/api/v1/server/UniProxy/user"
	r, err := c.client.R().
		SetContext(ctx).
		SetHeader("If-None-Match", c.userEtag).
		SetHeader("X-Response-Format", "msgpack").
		SetDoNotParseResponse(true).
		Get(path)
	if err != nil {
		return nil, err
	}
	if r == nil || r.RawResponse == nil {
		return nil, fmt.Errorf("received nil response or raw response")
	}
	defer r.RawResponse.Body.Close()

	if r.StatusCode() == 304 {
		return nil, nil
	}
	userlist := &UserListBody{}
	if strings.Contains(r.Header().Get("Content-Type"), "application/x-msgpack") {
		decoder := msgpack.NewDecoder(r.RawResponse.Body)
		if err := decoder.Decode(userlist); err != nil {
			return nil, fmt.Errorf("decode user list error: %w", err)
		}
	} else {
		dec := jsontext.NewDecoder(r.RawResponse.Body)
		for {
			tok, err := dec.ReadToken()
			if err != nil {
				return nil, fmt.Errorf("decode user list error: %w", err)
			}
			if tok.Kind() == '"' && tok.String() == "users" {
				break
			}
		}
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, fmt.Errorf("decode user list error: %w", err)
		}
		if tok.Kind() != '[' {
			return nil, fmt.Errorf(`decode user list error: expected "users" array`)
		}
		for dec.PeekKind() != ']' {
			val, err := dec.ReadValue()
			if err != nil {
				return nil, fmt.Errorf("decode user list error: read user object: %w", err)
			}
			var u UserInfo
			if err := json.Unmarshal(val, &u); err != nil {
				return nil, fmt.Errorf("decode user list error: unmarshal user error: %w", err)
			}
			userlist.Users = append(userlist.Users, u)
		}
	}
	c.userEtag = r.Header().Get("ETag")
	if userlist.Users == nil {
		// 200 OK 且服务端返回空数组时，显式返回非 nil 空切片以区别于 304 Not Modified，
		// 确保节点上最后 1 位被静默投毒/流量耗尽的用户也能立即被 DelUsers 踢除并断开存量长连接。
		return []UserInfo{}, nil
	}
	return userlist.Users, nil
}

// GetUserAlive will fetch the alive_ip count for users
func (c *Client) GetUserAlive(ctx context.Context) (map[int]int, error) {
	c.AliveMap = &AliveMap{}
	const path = "/api/v1/server/UniProxy/alivelist"
	r, err := c.client.R().
		SetContext(ctx).
		ForceContentType("application/json").
		Get(path)
	if err != nil {
		return nil, err
	}
	if r == nil || r.RawResponse == nil {
		return nil, errors.New("empty response from alivelist")
	}
	defer r.RawResponse.Body.Close()
	if r.StatusCode() >= 399 {
		return nil, fmt.Errorf("alivelist returned status %d", r.StatusCode())
	}
	if err := json.Unmarshal(r.Body(), c.AliveMap); err != nil {
		return nil, fmt.Errorf("unmarshal user alive list error: %w", err)
	}
	if c.AliveMap.Alive == nil {
		c.AliveMap.Alive = make(map[int]int)
	}
	return c.AliveMap.Alive, nil
}

type UserTraffic struct {
	UID      int
	Upload   int64
	Download int64
}

// ReportUserTraffic reports the user traffic and returns optional immediate kick instructions from the panel.
func (c *Client) ReportUserTraffic(ctx context.Context, userTraffic []UserTraffic) (*PushTrafficResponse, error) {
	data := make(map[int][]int64, len(userTraffic))
	for i := range userTraffic {
		data[userTraffic[i].UID] = []int64{userTraffic[i].Upload, userTraffic[i].Download}
	}
	const path = "/api/v1/server/UniProxy/push"
	resp, err := c.client.R().
		SetContext(ctx).
		SetBody(data).
		ForceContentType("application/json").
		Post(path)
	if err != nil {
		return nil, err
	}
	out := &PushTrafficResponse{Data: true}
	if resp != nil && len(resp.Body()) > 0 {
		_ = json.Unmarshal(resp.Body(), out)
	}
	return out, nil
}

func (c *Client) ReportNodeOnlineUsers(ctx context.Context, data *map[int][]string) error {
	const path = "/api/v1/server/UniProxy/alive"
	resp, err := c.client.R().
		SetContext(ctx).
		SetBody(data).
		ForceContentType("application/json").
		Post(path)
	if err != nil {
		return err
	}
	if resp != nil && resp.StatusCode() >= 400 {
		return fmt.Errorf("report online users returned status %d", resp.StatusCode())
	}
	return nil
}
