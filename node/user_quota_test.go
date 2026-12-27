package node

import (
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
)

func TestCompareUserListDetectsQuotaAndExpiryChanges(t *testing.T) {
	oldUsers := []panel.UserInfo{
		{Id: 1, Uuid: "u1", QuotaBytes: 0, ExpiredAt: 0},
		{Id: 2, Uuid: "u2", QuotaBytes: 1024, ExpiredAt: 1000},
	}
	newUsers := []panel.UserInfo{
		{Id: 1, Uuid: "u1", QuotaBytes: 4096, ExpiredAt: 0},
		{Id: 2, Uuid: "u2", QuotaBytes: 1024, ExpiredAt: 2000},
	}
	del, add, mod := compareUserList(oldUsers, newUsers)
	if len(del) != 0 || len(add) != 0 || len(mod) != 2 {
		t.Fatalf("expected 2 modified, got del=%d add=%d mod=%d", len(del), len(add), len(mod))
	}
}

func TestRemoveUsersFromLocalList(t *testing.T) {
	c := &Controller{
		userList: []panel.UserInfo{
			{Id: 10, Uuid: "u-10"},
			{Id: 20, Uuid: "u-20"},
			{Id: 30, Uuid: "u-30"},
		},
	}
	removed := c.removeUsersFromLocalList([]int{10}, []string{"u-30"})
	if len(removed) != 2 {
		t.Fatalf("expected 2 removed, got %d", len(removed))
	}
	if len(c.userList) != 1 || c.userList[0].Id != 20 {
		t.Fatalf("expected only user 20 kept, got %+v", c.userList)
	}
}
