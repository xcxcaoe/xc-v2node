package limiter

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/format"
	"github.com/wyx2685/v2node/common/rate"
)

var limitLock sync.RWMutex
var limiter map[string]*Limiter

func Init() {
	limiter = map[string]*Limiter{}
}

type Limiter struct {
	Nodetype       string         // Node type, e.g. "v2ray", "trojan", "shadowsocks"
	SpeedLimit     int            // Node speed limit in Mbps
	UserOnlineIP   *sync.Map      // Key: TagUUID, value: {Key: Ip, value: Uid}
	OldUserOnline  *sync.Map      // Legacy field kept for compatibility; runtime uses oldUserOnlinePtr
	oldUserOnlineP atomic.Pointer[sync.Map]
	UUIDtoUID      map[string]int // Key: UUID, value: Uid
	UserLimitInfo  *sync.Map      // Key: TagUUID value: *UserLimitInfo
	SpeedLimiter   *sync.Map      // key: TagUUID, value: *DynamicBucket
	AliveList      map[int]int    // Key: Uid, value: alive_ip
	mu             sync.RWMutex
	quotaHandlerMu sync.RWMutex
	quotaHandler   func(uid int, uuid string, reason string)
}

type UserLimitInfo struct {
	UID               int
	UUID              string
	SpeedLimit        int
	DeviceLimit       int
	DynamicSpeedLimit int
	ExpireTime        int64
	OverLimit         bool
	// 本地毫秒级流量配额与到期硬熔断状态（热路径纯原子操作，零锁开销）
	QuotaBytes    atomic.Int64
	ExpiredAt     atomic.Int64
	LocalUsed     atomic.Int64
	QuotaExceeded atomic.Bool
}

func AddLimiter(nodetype string, tag string, users []panel.UserInfo, aliveList map[int]int) *Limiter {
	oldMap := new(sync.Map)
	l := &Limiter{
		Nodetype:      nodetype,
		UserOnlineIP:  new(sync.Map),
		UserLimitInfo: new(sync.Map),
		SpeedLimiter:  new(sync.Map),
		AliveList:     aliveList,
		OldUserOnline: oldMap,
	}
	l.oldUserOnlineP.Store(oldMap)
	uuidmap := make(map[string]int, len(users))
	for i := range users {
		uuidmap[users[i].Uuid] = users[i].Id
		userLimit := &UserLimitInfo{
			UID:  users[i].Id,
			UUID: users[i].Uuid,
		}
		if users[i].SpeedLimit != 0 {
			userLimit.SpeedLimit = users[i].SpeedLimit
		}
		if users[i].DeviceLimit != 0 {
			userLimit.DeviceLimit = users[i].DeviceLimit
		}
		userLimit.QuotaBytes.Store(users[i].QuotaBytes)
		userLimit.ExpiredAt.Store(users[i].ExpiredAt)
		userLimit.OverLimit = false
		l.UserLimitInfo.Store(format.UserTag(tag, users[i].Uuid), userLimit)
	}
	l.UUIDtoUID = uuidmap
	limitLock.Lock()
	limiter[tag] = l
	limitLock.Unlock()
	return l
}

func GetLimiter(tag string) (info *Limiter, err error) {
	limitLock.RLock()
	info, ok := limiter[tag]
	limitLock.RUnlock()
	if !ok {
		return nil, errors.New("not found")
	}
	return info, nil
}

func DeleteLimiter(tag string) {
	limitLock.Lock()
	delete(limiter, tag)
	limitLock.Unlock()
}

// SetAliveList 并发安全地更新跨节点在线设备快照，消除定时拉取与连接热路径之间的 map 读写竞态。
func (l *Limiter) SetAliveList(alive map[int]int) {
	if alive == nil {
		alive = make(map[int]int)
	}
	l.mu.Lock()
	l.AliveList = alive
	l.mu.Unlock()
}

func (l *Limiter) getOldOnlineMap() *sync.Map {
	if m := l.oldUserOnlineP.Load(); m != nil {
		return m
	}
	return l.OldUserOnline
}

// SetQuotaHandler 注册本地流量耗尽或到期熔断回调（触发后由 Controller 立即踢断存量连接并上报尾流）。
func (l *Limiter) SetQuotaHandler(fn func(uid int, uuid string, reason string)) {
	l.quotaHandlerMu.Lock()
	l.quotaHandler = fn
	l.quotaHandlerMu.Unlock()
}

func (l *Limiter) triggerQuotaExceeded(u *UserLimitInfo, reason string) {
	if u == nil {
		return
	}
	if !u.QuotaExceeded.CompareAndSwap(false, true) {
		return
	}
	l.quotaHandlerMu.RLock()
	fn := l.quotaHandler
	l.quotaHandlerMu.RUnlock()
	if fn != nil {
		uid, uuid := u.UID, u.UUID
		go fn(uid, uuid, reason)
	}
}

// RecordTraffic 在转发读写热路径原子累加本地消耗字节，并毫秒级判定是否耗尽配额或已过到期时间戳。
// 返回 true 表示当前连接应立即中止。
func (l *Limiter) RecordTraffic(u *UserLimitInfo, n int64) bool {
	if u == nil {
		return false
	}
	if u.QuotaExceeded.Load() {
		return true
	}
	if exp := u.ExpiredAt.Load(); exp > 0 && time.Now().Unix() >= exp {
		l.triggerQuotaExceeded(u, "expired")
		return true
	}
	if quota := u.QuotaBytes.Load(); quota > 0 && n > 0 {
		if u.LocalUsed.Add(n) >= quota {
			l.triggerQuotaExceeded(u, "quota_exceeded")
			return true
		}
	}
	return false
}

// CollectExpiredUsers 扫描并返回本地已到达或超过 ExpiredAt 的用户，供周期兜底清理静默挂机连接。
func (l *Limiter) CollectExpiredUsers(now int64) []panel.UserInfo {
	var expired []panel.UserInfo
	l.UserLimitInfo.Range(func(_, value interface{}) bool {
		u := value.(*UserLimitInfo)
		if exp := u.ExpiredAt.Load(); exp > 0 && now >= exp {
			u.QuotaExceeded.Store(true)
			expired = append(expired, panel.UserInfo{
				Id:   u.UID,
				Uuid: u.UUID,
			})
		}
		return true
	})
	return expired
}

func (l *Limiter) UpdateUser(tag string, added []panel.UserInfo, deleted []panel.UserInfo, modified []panel.UserInfo) {
	l.mu.Lock()
	for i := range deleted {
		tagUUID := format.UserTag(tag, deleted[i].Uuid)
		if v, ok := l.UserLimitInfo.Load(tagUUID); ok {
			v.(*UserLimitInfo).QuotaExceeded.Store(true)
		}
		l.UserLimitInfo.Delete(tagUUID)
		l.UserOnlineIP.Delete(tagUUID)
		l.SpeedLimiter.Delete(tagUUID)
		delete(l.UUIDtoUID, deleted[i].Uuid)
		if l.AliveList != nil {
			delete(l.AliveList, deleted[i].Id)
		}
	}
	for i := range modified {
		tagUUID := format.UserTag(tag, modified[i].Uuid)
		if v, ok := l.UserLimitInfo.Load(tagUUID); ok {
			u := v.(*UserLimitInfo)
			u.SpeedLimit = modified[i].SpeedLimit
			u.DeviceLimit = modified[i].DeviceLimit
			oldQuota := u.QuotaBytes.Load()
			oldExp := u.ExpiredAt.Load()
			if oldQuota != modified[i].QuotaBytes || oldExp != modified[i].ExpiredAt {
				u.QuotaBytes.Store(modified[i].QuotaBytes)
				u.ExpiredAt.Store(modified[i].ExpiredAt)
				u.LocalUsed.Store(0)
				u.QuotaExceeded.Store(false)
			}
			l.UserLimitInfo.Store(tagUUID, u)
		}
		limit := int64(determineSpeedLimit(l.SpeedLimit, modified[i].SpeedLimit)) * 1000000 / 8
		if limit > 0 {
			if v, ok := l.SpeedLimiter.Load(tagUUID); ok {
				d := v.(*rate.DynamicBucket)
				d.Update(limit)
			} else {
				d := rate.NewDynamicBucket(limit)
				l.SpeedLimiter.Store(tagUUID, d)
			}
		} else {
			l.SpeedLimiter.Delete(tagUUID)
		}
	}
	for i := range added {
		userLimit := &UserLimitInfo{
			UID:  added[i].Id,
			UUID: added[i].Uuid,
		}
		if added[i].SpeedLimit != 0 {
			userLimit.SpeedLimit = added[i].SpeedLimit
			userLimit.ExpireTime = 0
		}
		if added[i].DeviceLimit != 0 {
			userLimit.DeviceLimit = added[i].DeviceLimit
		}
		userLimit.QuotaBytes.Store(added[i].QuotaBytes)
		userLimit.ExpiredAt.Store(added[i].ExpiredAt)
		userLimit.OverLimit = false
		l.UserLimitInfo.Store(format.UserTag(tag, added[i].Uuid), userLimit)
		l.UUIDtoUID[added[i].Uuid] = added[i].Id
	}
	l.mu.Unlock()
}

func (l *Limiter) UpdateDynamicSpeedLimit(tag, uuid string, limit int, expire time.Time) error {
	if v, ok := l.UserLimitInfo.Load(format.UserTag(tag, uuid)); ok {
		info := v.(*UserLimitInfo)
		info.DynamicSpeedLimit = limit
		info.ExpireTime = expire.Unix()
	} else {
		return errors.New("not found")
	}
	return nil
}

// CheckLimit 保留向后兼容签名，内部复用 CheckLimitWithUser。
func (l *Limiter) CheckLimit(taguuid string, ip string, noUDPsource bool) (DynamicBucket *rate.DynamicBucket, Reject bool) {
	b, _, reject := l.CheckLimitWithUser(taguuid, ip, noUDPsource)
	return b, reject
}

// CheckLimitWithUser 校验限速、设备数、本地剩余流量配额与到期时间戳，并返回 *UserLimitInfo 供转发热路径零锁记账。
func (l *Limiter) CheckLimitWithUser(taguuid string, ip string, noUDPsource bool) (DynamicBucket *rate.DynamicBucket, UserInfo *UserLimitInfo, Reject bool) {
	// check if ipv4 mapped ipv6
	ip = strings.TrimPrefix(ip, "::ffff:")

	// check and gen speed limit Bucket
	nodeLimit := l.SpeedLimit
	userLimit := 0
	deviceLimit := 0
	var uid int
	var u *UserLimitInfo
	if v, ok := l.UserLimitInfo.Load(taguuid); ok {
		u = v.(*UserLimitInfo)
		// 1. 优先拦截已熔断/已到期/本地配额已耗尽用户
		if u.QuotaExceeded.Load() {
			return nil, nil, true
		}
		if exp := u.ExpiredAt.Load(); exp > 0 && time.Now().Unix() >= exp {
			l.triggerQuotaExceeded(u, "expired")
			return nil, nil, true
		}
		if quota := u.QuotaBytes.Load(); quota > 0 && u.LocalUsed.Load() >= quota {
			l.triggerQuotaExceeded(u, "quota_exceeded")
			return nil, nil, true
		}
		deviceLimit = u.DeviceLimit
		uid = u.UID
		if u.ExpireTime < time.Now().Unix() && u.ExpireTime != 0 {
			if u.SpeedLimit != 0 {
				userLimit = u.SpeedLimit
				u.DynamicSpeedLimit = 0
				u.ExpireTime = 0
			} else {
				l.UserLimitInfo.Delete(taguuid)
			}
		} else {
			userLimit = determineSpeedLimit(u.SpeedLimit, u.DynamicSpeedLimit)
		}
	} else {
		return nil, nil, true
	}
	if noUDPsource || l.Nodetype == "hysteria2" || l.Nodetype == "tuic" {
		// 热路径优化：已记录在线用户的连接优先走无堆分配快路径，避免每次连接都 new(sync.Map)
		oldOnline := l.getOldOnlineMap()
		if v, exists := l.UserOnlineIP.Load(taguuid); exists {
			ipMap := v.(*sync.Map)
			if _, ipKnown := ipMap.Load(ip); !ipKnown {
				l.mu.RLock()
				aliveIp := l.AliveList[uid]
				l.mu.RUnlock()
				if _, loaded := ipMap.LoadOrStore(ip, uid); !loaded {
					if oldOnline != nil {
						if ov, ok := oldOnline.Load(ip); ok && ov.(int) == uid {
							oldOnline.Delete(ip)
						} else if deviceLimit > 0 && deviceLimit <= aliveIp {
							ipMap.Delete(ip)
							return nil, nil, true
						}
					} else if deviceLimit > 0 && deviceLimit <= aliveIp {
						ipMap.Delete(ip)
						return nil, nil, true
					}
				}
			}
		} else {
			l.mu.RLock()
			aliveIp := l.AliveList[uid]
			l.mu.RUnlock()
			newipMap := new(sync.Map)
			newipMap.Store(ip, uid)
			if v, loaded := l.UserOnlineIP.LoadOrStore(taguuid, newipMap); loaded {
				oldipMap := v.(*sync.Map)
				if _, loaded := oldipMap.LoadOrStore(ip, uid); !loaded {
					if oldOnline != nil {
						if ov, ok := oldOnline.Load(ip); ok && ov.(int) == uid {
							oldOnline.Delete(ip)
						} else if deviceLimit > 0 && deviceLimit <= aliveIp {
							oldipMap.Delete(ip)
							return nil, nil, true
						}
					} else if deviceLimit > 0 && deviceLimit <= aliveIp {
						oldipMap.Delete(ip)
						return nil, nil, true
					}
				}
			} else if oldOnline != nil {
				if ov, ok := oldOnline.Load(ip); ok && ov.(int) == uid {
					oldOnline.Delete(ip)
				} else if deviceLimit > 0 && deviceLimit <= aliveIp {
					l.UserOnlineIP.Delete(taguuid)
					return nil, nil, true
				}
			} else if deviceLimit > 0 && deviceLimit <= aliveIp {
				l.UserOnlineIP.Delete(taguuid)
				return nil, nil, true
			}
		}
	}

	limit := int64(determineSpeedLimit(nodeLimit, userLimit)) * 1000000 / 8 // If you need the Speed limit
	if limit > 0 {
		if v, ok := l.SpeedLimiter.Load(taguuid); ok {
			return v.(*rate.DynamicBucket), u, false
		} else {
			d := rate.NewDynamicBucket(limit)
			l.SpeedLimiter.Store(taguuid, d)
			return d, u, false
		}
	} else {
		return nil, u, false
	}
}

func (l *Limiter) GetOnlineDevice() (*[]panel.OnlineUser, error) {
	var onlineUser []panel.OnlineUser
	nextOld := new(sync.Map)
	l.UserOnlineIP.Range(func(key, value interface{}) bool {
		taguuid := key.(string)
		ipMap := value.(*sync.Map)
		ipMap.Range(func(key, value interface{}) bool {
			uid := value.(int)
			ip := key.(string)
			nextOld.Store(ip, uid)
			onlineUser = append(onlineUser, panel.OnlineUser{UID: uid, IP: ip})
			return true
		})
		l.UserOnlineIP.Delete(taguuid) // Reset online device
		return true
	})
	l.oldUserOnlineP.Store(nextOld)

	return &onlineUser, nil
}

type UserIpList struct {
	Uid    int      `json:"Uid"`
	IpList []string `json:"Ips"`
}
