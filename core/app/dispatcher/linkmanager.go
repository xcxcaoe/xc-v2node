package dispatcher

import (
	"io"
	sync "sync"

	"github.com/wyx2685/v2node/limiter"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

type ManagedWriter struct {
	writer  buf.Writer
	manager *LinkManager
}

func (w *ManagedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return w.writer.WriteMultiBuffer(mb)
}

func (w *ManagedWriter) Close() error {
	w.manager.RemoveWriter(w)
	return common.Close(w.writer)
}

type managedLinkEndpoints struct {
	extraWriters []buf.Writer
	readers      []buf.Reader
}

type LinkManager struct {
	links  map[*ManagedWriter]managedLinkEndpoints
	mu     sync.RWMutex
	closed bool
}

// AddLink 登记一条会话的双向读写端点（含上行与下行）。若该用户已被踢断(closed=true)，返回 false 拒绝并发逃逸建连。
func (m *LinkManager) AddLink(writer *ManagedWriter, reader buf.Reader, extraWriters []buf.Writer, extraReaders ...buf.Reader) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	if m.links == nil {
		m.links = make(map[*ManagedWriter]managedLinkEndpoints)
	}
	readers := make([]buf.Reader, 0, 1+len(extraReaders))
	if reader != nil {
		readers = append(readers, reader)
	}
	for _, r := range extraReaders {
		if r != nil {
			readers = append(readers, r)
		}
	}
	m.links[writer] = managedLinkEndpoints{
		extraWriters: extraWriters,
		readers:      readers,
	}
	return true
}

func (m *LinkManager) RemoveWriter(writer *ManagedWriter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		delete(m.links, writer)
	}
}

// CloseAll 强制瞬时双向掐断该用户的全部存量上行与下行管道，覆盖下载大文件、QUIC/UDP、长连接复用等全场景。
func (m *LinkManager) CloseAll() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true

	links := m.links
	m.links = make(map[*ManagedWriter]managedLinkEndpoints)
	m.mu.Unlock()

	for w, ep := range links {
		if w != nil && w.writer != nil {
			common.Close(w.writer)
		}
		for _, ew := range ep.extraWriters {
			if ew != nil {
				common.Close(ew)
			}
		}
		for _, r := range ep.readers {
			if r != nil {
				common.Interrupt(r)
			}
		}
	}
}

// QuotaGuardWriter 毫秒级本地流量配额与到期熔断写拦截器，挂在 SizeStatWriter 之后，
// 确保最后一份超限数据先被统计进待上报计数器，再即刻返回 EOF 终止转发。
type QuotaGuardWriter struct {
	Writer buf.Writer
	Limit  *limiter.Limiter
	User   *limiter.UserLimitInfo
}

func (q *QuotaGuardWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if q.Limit != nil && q.User != nil {
		if q.Limit.RecordTraffic(q.User, int64(mb.Len())) {
			buf.ReleaseMulti(mb)
			return io.EOF
		}
	}
	return q.Writer.WriteMultiBuffer(mb)
}

func (q *QuotaGuardWriter) Close() error {
	return common.Close(q.Writer)
}
