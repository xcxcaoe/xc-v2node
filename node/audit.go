package node

import (
	"context"
	"errors"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/wyx2685/v2node/common/audit"
	"github.com/wyx2685/v2node/common/task"
)

// syncAuditRules 从面板拉取审计规则，有变化时替换，并支持热调整独立上报间隔。
func (c *Controller) syncAuditRules(ctx context.Context) error {
	rules, changed, err := c.apiClient.GetAuditRules(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		log.WithFields(log.Fields{"tag": c.tag, "err": err}).Error("Get audit rules failed")
		return nil
	}
	if changed {
		c.auditor.SetRules(rules)
		c.reconcileAuditTimer()
	}
	return nil
}

func (c *Controller) reconcileAuditTimer() {
	want := c.apiClient.AuditPushInterval()
	if c.auditReportPeriodic != nil && c.auditPushInterval == want {
		return
	}
	if c.auditReportPeriodic != nil {
		c.auditReportPeriodic.Close()
		c.auditReportPeriodic = nil
	}
	c.auditPushInterval = want
	var reloadCh chan struct{}
	if c.server != nil {
		reloadCh = c.server.ReloadCh
	}
	c.auditReportPeriodic = &task.Task{
		Name:     "reportAuditTask",
		Interval: want,
		Execute:  c.reportAudit,
		ReloadCh: reloadCh,
	}
	_ = c.auditReportPeriodic.Start(true)
	log.WithFields(log.Fields{"tag": c.tag, "interval": want.String()}).Info("Start independent audit report timer")
}

// reportAudit 上报审计命中记录，失败时放回等待下次上报。
func (c *Controller) reportAudit(ctx context.Context) error {
	records := c.auditor.Flush()
	if len(records) == 0 {
		return nil
	}
	if err := c.apiClient.ReportAudit(ctx, records); err != nil {
		c.auditor.Restore(records)
		log.WithFields(log.Fields{"tag": c.tag, "err": err}).Info("Report audit records failed")
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return nil
	}
	log.WithField("tag", c.tag).Infof("Report %d audit records", len(records))
	return nil
}

// startAudit 节点开启审计时注册审计器并拉取一次规则。
func (c *Controller) startAudit() {
	if !c.conf.AuditEnable {
		return
	}
	c.auditor = audit.Register(c.tag)
	_ = c.syncAuditRules(context.Background())
	c.reconcileAuditTimer()
}

// closeAudit 尽量上报剩余的审计记录后注销审计器。
func (c *Controller) closeAudit() {
	if c.auditReportPeriodic != nil {
		c.auditReportPeriodic.Close()
		c.auditReportPeriodic = nil
	}
	if c.auditor == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.reportAudit(ctx)
	audit.Remove(c.tag)
	c.auditor = nil
}
