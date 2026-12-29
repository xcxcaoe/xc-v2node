package node

import (
	"context"
	"errors"
	"time"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/task"
	vCore "github.com/wyx2685/v2node/core"
)

func (c *Controller) startTasks(node *panel.NodeInfo) {
	// fetch node info task
	c.nodeInfoMonitorPeriodic = &task.Task{
		Name:     "nodeInfoMonitor",
		Interval: node.PullInterval,
		Execute:  c.nodeInfoMonitor,
		ReloadCh: c.server.ReloadCh,
	}
	// fetch user list task
	c.userReportPeriodic = &task.Task{
		Name:     "reportUserTrafficTask",
		Interval: node.PushInterval,
		Execute:  c.reportUserTrafficTask,
		ReloadCh: c.server.ReloadCh,
	}
	log.WithField("tag", c.tag).Info("Start monitor node status")
	// delay to start nodeInfoMonitor
	_ = c.nodeInfoMonitorPeriodic.Start(false)
	log.WithField("tag", c.tag).Info("Start report node status")
	_ = c.userReportPeriodic.Start(false)
	if node.Security == panel.Tls {
		switch c.info.Common.CertInfo.CertMode {
		case "none", "", "file", "self", "remote":
		default:
			c.renewCertPeriodic = &task.Task{
				Name:     "renewCertTask",
				Interval: time.Hour * 24,
				Execute:  c.renewCertTask,
				ReloadCh: c.server.ReloadCh,
			}
			log.WithField("tag", c.tag).Info("Start renew cert")
			// delay to start renewCert
			_ = c.renewCertPeriodic.Start(true)
		}
	}
}

func (c *Controller) nodeInfoMonitor(ctx context.Context) (err error) {
	// get node info
	newN, err := c.apiClient.GetNodeInfo(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("Get node info failed")
		return nil
	}
	if newN != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
		}).Error("Got new node info, reload")
		if c.server.ReloadCh != nil {
			select {
			case c.server.ReloadCh <- struct{}{}:
			default:
			}
		} else {
			log.Panic("Reload failed")
		}
	}
	log.WithField("tag", c.tag).Debug("Node info no change")

	if c.auditor != nil {
		if err := c.syncAuditRules(ctx); err != nil {
			return err
		}
	}

	// get user info
	newU, err := c.apiClient.GetUserList(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("Get user list failed")
		return nil
	}
	// get user alive（接口短暂抖动时沿用上次快照，连续失败 >= 3 周期且持续 >= 120s 后降级为本机限制）
	newA, err := c.apiClient.GetUserAlive(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		if c.aliveFetchFailCount == 0 {
			c.aliveFetchFailSince = time.Now()
		}
		c.aliveFetchFailCount++
		grace := 3 * c.info.PullInterval
		if grace < 120*time.Second {
			grace = 120 * time.Second
		}
		if c.aliveFetchFailCount >= 3 && time.Since(c.aliveFetchFailSince) >= grace {
			c.limiter.SetAliveList(make(map[int]int))
			log.WithFields(log.Fields{
				"tag":   c.tag,
				"fails": c.aliveFetchFailCount,
				"err":   err,
			}).Warn("Get alive list persistently failed, falling back to local device limit")
		} else {
			log.WithFields(log.Fields{
				"tag":   c.tag,
				"fails": c.aliveFetchFailCount,
				"err":   err,
			}).Warn("Get alive list failed, keeping cached alive snapshot")
		}
	} else if newA != nil {
		c.aliveFetchFailCount = 0
		c.aliveFetchFailSince = time.Time{}
		c.limiter.SetAliveList(newA)
	}
	// 兜底清理已达本地到期时间戳的静默挂机用户（即便本周期面板返回 304 也能秒级剔除）
	if c.limiter != nil {
		if expiredUsers := c.limiter.CollectExpiredUsers(time.Now().Unix()); len(expiredUsers) > 0 {
			ids := make([]int, 0, len(expiredUsers))
			uuids := make([]string, 0, len(expiredUsers))
			for _, eu := range expiredUsers {
				ids = append(ids, eu.Id)
				uuids = append(uuids, eu.Uuid)
			}
			c.applyPanelKick(ids, uuids, "local_expiry_sweep")
		}
	}
	// node no changed, check users (304 Not Modified returns nil; 200 OK with empty []UserInfo{} must still remove all stale users)
	if newU == nil {
		log.WithField("tag", c.tag).Debug("User list no change")
		return nil
	}
	c.userMu.Lock()
	oldUsers := make([]panel.UserInfo, len(c.userList))
	copy(oldUsers, c.userList)
	c.userMu.Unlock()

	deleted, added, modified := compareUserList(oldUsers, newU)
	if len(deleted) > 0 {
		// have deleted users
		err = c.server.DelUsers(deleted, c.tag, c.info)
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Error("Delete users failed")
			return nil
		}
	}
	if len(added) > 0 {
		// have added users
		_, err = c.server.AddUsers(&vCore.AddUsersParams{
			Tag:      c.tag,
			NodeInfo: c.info,
			Users:    added,
		})
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Error("Add users failed")
			return nil
		}
	}
	if len(added) > 0 || len(deleted) > 0 || len(modified) > 0 {
		// update Limiter
		c.limiter.UpdateUser(c.tag, added, deleted, modified)
	}
	c.userMu.Lock()
	c.userList = newU
	c.userMu.Unlock()
	log.WithField("tag", c.tag).Infof("%d user deleted, %d user added, %d user modified", len(deleted), len(added), len(modified))
	return nil
}
