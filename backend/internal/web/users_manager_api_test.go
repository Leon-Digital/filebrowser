package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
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

	body := []byte(`{"which":["permissions"],"data":{"permissions":{"admin":true}}}`)
	req := httptest.NewRequest(http.MethodPatch, "/api/users?username=dirk.mueller", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	status, err := userPatchHandler(rec, req, &Context{User: manager})
	if status != http.StatusForbidden {
		t.Fatalf("exception permissions patch status=%d err=%v want 403", status, err)
	}

	t.Run("exception deletion requires actor password confirmation", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/api/users?username=dirk.mueller", nil)
		rec := httptest.NewRecorder()
		status, err := userDeleteHandler(rec, req, &Context{User: manager})
		if status != http.StatusUnauthorized {
			t.Fatalf("exception delete without confirmation status=%d err=%v want 401", status, err)
		}
	})
	t.Run("unassigned account still cannot be deleted", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/api/users?username=dirk-owned", nil)
		req.Header.Set("X-Password", "manager-password")
		rec := httptest.NewRecorder()
		status, err := userDeleteHandler(rec, req, &Context{User: manager})
		if status != http.StatusForbidden {
			t.Fatalf("unassigned delete status=%d err=%v want 403", status, err)
		}
	})
}


func TestUserManagerAPIHandlersCanUpdateAndDeleteOwnedAccount(t *testing.T) {
	setupTestEnv(t)
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", LoginMethod: users.LoginMethodPassword, UserManager: true,
		},
	}, "manager-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "managed", ManagedBy: "tom"},
	}, "managed-password")

	body := []byte(`{"which":["locale"],"data":{"locale":"de"}}`)
	req := httptest.NewRequest(http.MethodPatch, "/api/users?username=managed", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	status, err := userPatchHandler(rec, req, &Context{User: manager})
	if status != http.StatusNoContent || err != nil {
		t.Fatalf("update status=%d err=%v want 204", status, err)
	}
	updated, err := state.GetUserByUsername("managed")
	if err != nil {
		t.Fatalf("reload managed account: %v", err)
	}
	if updated.Locale != "de" {
		t.Fatalf("locale=%q want de", updated.Locale)
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/users?username=managed", nil)
	req.Header.Set("X-Password", "manager-password")
	rec = httptest.NewRecorder()
	status, err = userDeleteHandler(rec, req, &Context{User: manager})
	if status != http.StatusOK || err != nil {
		t.Fatalf("delete status=%d err=%v want 200", status, err)
	}
	if _, err := state.GetUserByUsername("managed"); err == nil {
		t.Fatal("managed account still exists after successful deletion")
	}
}


func TestUserManagerAPIHandlerCreatesOwnedAccountWithForcedPasswordChange(t *testing.T) {
	setupTestEnv(t)
	setUserManagerTestSources(t)
	previousSources := settings.Config.Server.Sources
	settings.Config.Server.Sources = []*settings.Source{
		{Path: "/nas-gemeinsam", Name: "Gemeinsam", Config: settings.SourceConfig{DefaultEnabled: true, DefaultUserScope: "/"}},
		{Path: "/nas-privat", Name: "Privat", Config: settings.SourceConfig{DefaultEnabled: true, DefaultUserScope: "/"}},
	}
	t.Cleanup(func() { settings.Config.Server.Sources = previousSources })
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", LoginMethod: users.LoginMethodPassword, UserManager: true,
			ManagedSources: []string{"Gemeinsam"},
		},
		BackendScopes: []users.BackendScope{{
			Path: "/nas-gemeinsam", Scope: "/band",
			Permissions: users.SourceFilePermissions{View: true, Download: true},
		}},
	}, "manager-password")

	body := []byte(`{"data":{"username":"created-by-tom","password":"initial-password","loginMethod":"password","scopes":[{"name":"Gemeinsam","scope":"/band/chor","permissions":{"view":true,"download":true}}]}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/users", bytes.NewReader(body))
	req.Header.Set("X-Password", "manager-password")
	rec := httptest.NewRecorder()
	status, err := usersPostHandler(rec, req, &Context{User: manager})
	if status != http.StatusCreated || err != nil {
		t.Fatalf("create status=%d err=%v want 201", status, err)
	}

	created, err := state.GetUserByUsername("created-by-tom")
	if err != nil {
		t.Fatalf("load created account: %v", err)
	}
	if created.ManagedBy != "tom" {
		t.Fatalf("ManagedBy=%q want tom", created.ManagedBy)
	}
	if created.LoginMethod != users.LoginMethodPassword || !created.RequirePasswordChange {
		t.Fatalf("created account login=%q requirePasswordChange=%v; want password login and forced change",
			created.LoginMethod, created.RequirePasswordChange)
	}
	if created.UserManager || created.Permissions.Admin || created.Permissions.Api || created.Permissions.Realtime {
		t.Fatal("created account unexpectedly received elevated management or global permissions")
	}
	if len(created.BackendScopes) != 1 || created.BackendScopes[0].Path != "/nas-gemeinsam" || created.BackendScopes[0].Scope != "/band/chor" {
		t.Fatalf("created account has unexpected backend scopes: %#v", created.BackendScopes)
	}
	for _, scope := range created.BackendScopes {
		if scope.Path == "/nas-privat" {
			t.Fatal("manager-created account inherited a globally default-enabled source outside the manager's allowlist")
		}
	}
}


func TestUserManagerAPIHandlerCannotPatchUnassignedAccount(t *testing.T) {
	setupTestEnv(t)
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", LoginMethod: users.LoginMethodPassword, UserManager: true,
		},
	}, "manager-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "unassigned", Locale: "en"},
	}, "unassigned-password")

	body := []byte(`{"which":["locale"],"data":{"locale":"de"}}`)
	req := httptest.NewRequest(http.MethodPatch, "/api/users?username=unassigned", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	status, err := userPatchHandler(rec, req, &Context{User: manager})
	if status != http.StatusForbidden {
		t.Fatalf("unassigned account patch status=%d err=%v want 403", status, err)
	}
}


func TestUserManagerAPIHandlerPasswordResetRequiresChange(t *testing.T) {
	setupTestEnv(t)
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", LoginMethod: users.LoginMethodPassword, UserManager: true,
		},
	}, "manager-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "managed", ManagedBy: "tom"},
	}, "old-managed-password")

	body := []byte(`{"which":["password"],"data":{"password":"Reset-managed-2026!"}}`)
	req := httptest.NewRequest(http.MethodPatch, "/api/users?username=managed", bytes.NewReader(body))
	req.Header.Set("X-Password", "manager-password")
	rec := httptest.NewRecorder()
	status, err := userPatchHandler(rec, req, &Context{User: manager})
	if status != http.StatusNoContent || err != nil {
		t.Fatalf("password reset status=%d err=%v want 204", status, err)
	}

	updated, err := state.GetUserByUsername("managed")
	if err != nil {
		t.Fatalf("reload managed account: %v", err)
	}
	if !updated.RequirePasswordChange {
		t.Fatal("manager-issued password reset must require a password change at next login")
	}
}
