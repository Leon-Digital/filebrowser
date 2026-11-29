package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
)

func createManagerAPITestUser(t *testing.T, user *users.User, password string) *users.User {
	t.Helper()
	if err := state.CreateUser(user, password); err != nil {
		t.Fatalf("create user %q: %v", user.Username, err)
	}
	loaded, err := state.GetUserByUsername(user.Username)
	if err != nil {
		t.Fatalf("reload user %q: %v", user.Username, err)
	}
	return &loaded
}

func TestUserManagerAPIHandlersLimitListAndRead(t *testing.T) {
	setupTestEnv(t)
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", LoginMethod: users.LoginMethodPassword, UserManager: true,
		},
	}, "manager-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "managed", ManagedBy: "tom"},
	}, "managed-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "dirk.mueller"},
	}, "exception-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "dirk-owned"},
	}, "other-password")

	req := httptest.NewRequest(http.MethodGet, "/api/users", nil)
	rec := httptest.NewRecorder()
	status, err := userGetHandler(rec, req, &Context{User: manager})
	if status != http.StatusOK || err != nil {
		t.Fatalf("list status=%d err=%v want 200", status, err)
	}
	var listed []users.FrontendUser
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode user list: %v", err)
	}
	seen := map[string]bool{}
	for _, user := range listed {
		seen[user.Username] = true
	}
	if !seen["managed"] || !seen["dirk.mueller"] {
		t.Fatalf("manager should see owned account and exception; got %#v", seen)
	}
	if seen["tom"] || seen["dirk-owned"] {
		t.Fatalf("manager must not see self or unassigned accounts in managed-user list; got %#v", seen)
	}

	for _, tc := range []struct {
		username string
		want     int
	}{
		{"managed", http.StatusOK},
		{"dirk.mueller", http.StatusOK},
		{"dirk-owned", http.StatusForbidden},
	} {
		t.Run("read_"+tc.username, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/users?username="+tc.username, nil)
			rec := httptest.NewRecorder()
			status, err := userGetHandler(rec, req, &Context{User: manager})
			if status != tc.want {
				t.Fatalf("status=%d err=%v want %d", status, err, tc.want)
			}
		})
	}
}

func TestUserManagerAPIHandlersProtectExceptionAndUnassignedAccounts(t *testing.T) {
	setupTestEnv(t)
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", LoginMethod: users.LoginMethodPassword, UserManager: true,
		},
	}, "manager-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "managed", ManagedBy: "tom"},
	}, "managed-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "dirk.mueller"},
	}, "exception-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "dirk-owned"},
	}, "other-password")

	body := []byte(`{"which":["permissions"],"data":{"permissions":{"share":false}}}`)
	req := httptest.NewRequest(http.MethodPatch, "/api/users?username=dirk.mueller", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	status, err := userPatchHandler(rec, req, &Context{User: manager})
	if status != http.StatusForbidden {
		t.Fatalf("exception permissions patch status=%d err=%v want 403", status, err)
	}

	for _, username := range []string{"dirk.mueller", "dirk-owned"} {
		t.Run("delete_"+username, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodDelete, "/api/users?username="+username, nil)
			rec := httptest.NewRecorder()
			status, err := userDeleteHandler(rec, req, &Context{User: manager})
			if status != http.StatusForbidden {
				t.Fatalf("delete status=%d err=%v want 403", status, err)
			}
		})
	}
}
