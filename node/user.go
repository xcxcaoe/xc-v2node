package node

import (
	"context"
	"errors"
	"time"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
)

func (c *Controller) reportUserTrafficTask(ctx context.Context) (err error) {
	var reportmin = 0
	var devicemin = 0
	if c.info.Common.BaseConfig != nil {
		reportmin = c.info.Common.BaseConfig.NodeReportMinTraffic
		devicemin = c.info.Common.BaseConfig.DeviceOnlineMinTraffic
	}
	userTraffic, _ := c.server.GetUserTrafficSlice(c.tag, reportmin)
	if len(userTraffic) > 0 {
		pushResp, err := c.apiClient.ReportUserTraffic(ctx, userTraffic)
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Info("Report user traffic failed")
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
		} else {
			log.WithField("tag", c.tag).Infof("Report %d users traffic", len(userTraffic))
			if pushResp != nil && (len(pushResp.KickUsers) > 0 || len(pushResp.KickUuids) > 0) {
				c.applyPanelKick(pushResp.KickUsers, pushResp.KickUuids, "panel_push_kick")
			}
		}
	}

	if onlineDevice, err := c.limiter.GetOnlineDevice(); err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Info("Get online device failed")
	} else {
		var result []panel.OnlineUser
		if len(*onlineDevice) > 0 {
			nocountUID := make(map[int]struct{})
			if devicemin > 0 {
				trafficByUID := make(map[int]int64, len(userTraffic))
				for _, traffic := range userTraffic {
					trafficByUID[traffic.UID] += traffic.Upload + traffic.Download
				}
				minBytes := int64(devicemin) * 1000
				for _, online := range *onlineDevice {
					if trafficByUID[online.UID] < minBytes {
						nocountUID[online.UID] = struct{}{}
					}
				}
			}
			for _, online := range *onlineDevice {
				if _, ok := nocountUID[online.UID]; !ok {
					result = append(result, online)
				}
			}
		}

		data, currentActiveUIDs := c.buildOnlineReportPayload(result)
		if len(data) > 0 {
			if err := c.apiClient.ReportNodeOnlineUsers(ctx, &data); err != nil {
				log.WithFields(log.Fields{
					"tag": c.tag,
					"err": err,
				}).Info("Report online users failed")
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return err
				}
			} else {
				c.commitReportedOnlineUIDs(currentActiveUIDs)
				if len(*onlineDevice) > 0 || len(data) > 0 {
					log.WithField("tag", c.tag).Infof("Total %d online users, %d Reported (%d slots synced)", len(*onlineDevice), len(result), len(data))
				}
			}
		}
	}

	return nil
}

// buildOnlineReportPayload 构造上报给面板 /UniProxy/alive 的快照：
// 对本周期活跃达标用户上报 IP 列表；对上一周期曾在本节点上报在线、但本周期已离线或未达流量阈值的用户，
// 主动发送空数组 [] 通知面板立即清除本节点设备名额（对标 oxrift 跨节点设备名额秒级释放）。
func (c *Controller) buildOnlineReportPayload(active []panel.OnlineUser) (map[int][]string, map[int]struct{}) {
	data := make(map[int][]string)
	currentUIDs := make(map[int]struct{})
	for _, onlineuser := range active {
		data[onlineuser.UID] = append(data[onlineuser.UID], onlineuser.IP)
		currentUIDs[onlineuser.UID] = struct{}{}
	}

	c.reportedOnlineMu.Lock()
	for prevUID := range c.reportedOnlineUIDs {
		if _, stillOnline := data[prevUID]; !stillOnline {
			data[prevUID] = []string{}
		}
	}
	c.reportedOnlineMu.Unlock()

	return data, currentUIDs
}

// commitReportedOnlineUIDs 仅在面板确认 2xx 后提交最新活跃集合；若上报失败则保留旧集合以便下周期重试释放，避免名额卡死。
func (c *Controller) commitReportedOnlineUIDs(currentUIDs map[int]struct{}) {
	c.reportedOnlineMu.Lock()
	c.reportedOnlineUIDs = currentUIDs
	c.reportedOnlineMu.Unlock()
}

// handleLocalQuotaExceeded 当转发热路径检测到某用户达到本地剩余配额或到达到期时间戳时毫秒级触发：
// 1. 立即移除入站鉴权并双向强断该用户的全部存量活跃连接；
// 2. 暂保留待上报流量计数并立即将尾流上报给面板（促使面板秒级扣满并同步阻断全站其他节点）；
// 3. 清理残留流量计数并更新本地用户列表。
func (c *Controller) handleLocalQuotaExceeded(uid int, uuid string, reason string) {
	if uuid == "" {
		return
	}
	target := panel.UserInfo{Id: uid, Uuid: uuid}
	removed := c.removeUsersFromLocalList([]int{uid}, []string{uuid})
	if len(removed) == 0 {
		removed = []panel.UserInfo{target}
	}

	if c.limiter != nil {
		c.limiter.UpdateUser(c.tag, nil, removed, nil)
	}
	if c.server != nil {
		if err := c.server.KickUsers(removed, c.tag, true); err != nil {
			log.WithFields(log.Fields{
				"tag":    c.tag,
				"uid":    uid,
				"reason": reason,
				"err":    err,
			}).Warn("Local quota kick users failed")
		}
	}

	log.WithFields(log.Fields{
		"tag":    c.tag,
		"uid":    uid,
		"reason": reason,
	}).Infof("Local circuit-breaker kicked user immediately")

	c.flushTrafficAfterLocalKick(uuid)
}

func (c *Controller) flushTrafficAfterLocalKick(uuid string) {
	c.kickReportMu.Lock()
	defer c.kickReportMu.Unlock()
	if c.server == nil {
		return
	}
	defer c.server.ClearUserTrafficState(c.tag, uuid)

	// 强制 mintraffic=0，把刚跑满的最后一截尾流 100% 立即送达面板
	userTraffic, _ := c.server.GetUserTrafficSlice(c.tag, 0)
	if len(userTraffic) == 0 || c.apiClient == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pushResp, err := c.apiClient.ReportUserTraffic(ctx, userTraffic)
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Warn("Flush traffic after local quota kick failed")
		return
	}
	if pushResp != nil && (len(pushResp.KickUsers) > 0 || len(pushResp.KickUuids) > 0) {
		c.applyPanelKick(pushResp.KickUsers, pushResp.KickUuids, "panel_push_kick_after_flush")
	}
}

// applyPanelKick 处理面板在 /UniProxy/push 响应中回推的瞬时踢人名单。
func (c *Controller) applyPanelKick(kickUsers []int, kickUuids []string, reason string) {
	toKick := c.removeUsersFromLocalList(kickUsers, kickUuids)
	if len(toKick) == 0 {
		return
	}
	if c.limiter != nil {
		c.limiter.UpdateUser(c.tag, nil, toKick, nil)
	}
	if c.server != nil {
		if err := c.server.DelUsers(toKick, c.tag, c.info); err != nil {
			log.WithFields(log.Fields{
				"tag":    c.tag,
				"reason": reason,
				"count":  len(toKick),
				"err":    err,
			}).Warn("Apply panel kick failed")
		}
	}
	log.WithFields(log.Fields{
		"tag":    c.tag,
		"reason": reason,
		"count":  len(toKick),
	}).Infof("Kicked %d users immediately by panel instruction", len(toKick))
}

func (c *Controller) removeUsersFromLocalList(uids []int, uuids []string) []panel.UserInfo {
	uidSet := make(map[int]struct{}, len(uids))
	for _, id := range uids {
		if id > 0 {
			uidSet[id] = struct{}{}
		}
	}
	uuidSet := make(map[string]struct{}, len(uuids))
	for _, u := range uuids {
		if u != "" {
			uuidSet[u] = struct{}{}
		}
	}
	if len(uidSet) == 0 && len(uuidSet) == 0 {
		return nil
	}

	c.userMu.Lock()
	defer c.userMu.Unlock()
	if len(c.userList) == 0 {
		return nil
	}
	kept := make([]panel.UserInfo, 0, len(c.userList))
	var removed []panel.UserInfo
	for _, u := range c.userList {
		_, hitID := uidSet[u.Id]
		_, hitUUID := uuidSet[u.Uuid]
		if hitID || hitUUID {
			removed = append(removed, u)
		} else {
			kept = append(kept, u)
		}
	}
	c.userList = kept
	return removed
}

func compareUserList(old, new []panel.UserInfo) (deleted, added, modified []panel.UserInfo) {
	oldMap := make(map[string]panel.UserInfo, len(old))
	for _, u := range old {
		oldMap[u.Uuid] = u
	}

	for _, u := range new {
		if o, ok := oldMap[u.Uuid]; !ok {
			added = append(added, u)
		} else {
			if o.SpeedLimit != u.SpeedLimit ||
				o.DeviceLimit != u.DeviceLimit ||
				o.QuotaBytes != u.QuotaBytes ||
				o.ExpiredAt != u.ExpiredAt {
				modified = append(modified, u)
			}
			delete(oldMap, u.Uuid)
		}
	}

	for _, o := range oldMap {
		deleted = append(deleted, o)
	}

	return deleted, added, modified
}
