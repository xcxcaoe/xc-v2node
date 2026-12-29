package limiter

import (
	"fmt"
	"sync"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
)

func TestLimiter_ConcurrentAliveListAndOnlineDeviceNoRace(t *testing.T) {
	Init()
	users := []panel.UserInfo{
		{Id: 101, Uuid: "uuid-101", DeviceLimit: 2},
		{Id: 102, Uuid: "uuid-102", DeviceLimit: 1},
	}
	l := AddLimiter("vless", "tag-race", users, map[int]int{101: 1, 102: 1})
	defer DeleteLimiter("tag-race")

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				ip := fmt.Sprintf("10.0.%d.%d", id, i%3)
				l.CheckLimitWithUser("tag-race|uuid-101", ip, true)
				if i%10 == 0 {
					l.SetAliveList(map[int]int{101: i % 2, 102: 1})
				}
				if i%15 == 0 {
					_, _ = l.GetOnlineDevice()
				}
			}
		}(g)
	}
	wg.Wait()
}
