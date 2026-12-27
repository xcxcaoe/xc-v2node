package dispatcher

import (
	"io"
	"sync/atomic"
	"time"

	"github.com/wyx2685/v2node/limiter"
	"github.com/xtls/xray-core/common/buf"
)

var _ buf.TimeoutReader = (*CounterReader)(nil)

type CounterReader struct {
	Reader  buf.TimeoutReader
	Counter *atomic.Int64
	Limit   *limiter.Limiter
	User    *limiter.UserLimitInfo
}

func (c *CounterReader) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	mb, err := c.Reader.ReadMultiBufferTimeout(time.Second)
	if err != nil {
		return nil, err
	}
	if n := int64(mb.Len()); n > 0 {
		c.Counter.Add(n)
		if c.Limit != nil && c.User != nil && c.Limit.RecordTraffic(c.User, n) {
			buf.ReleaseMulti(mb)
			return nil, io.EOF
		}
	}
	return mb, nil
}

func (c *CounterReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := c.Reader.ReadMultiBuffer()
	if err != nil {
		return nil, err
	}
	if n := int64(mb.Len()); n > 0 {
		c.Counter.Add(n)
		if c.Limit != nil && c.User != nil && c.Limit.RecordTraffic(c.User, n) {
			buf.ReleaseMulti(mb)
			return nil, io.EOF
		}
	}
	return mb, nil
}
