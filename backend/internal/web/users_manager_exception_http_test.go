package web

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
)

func TestUserManagerHTTPExceptionAllowsOnlyProfileAndPasswordEdits(t *testing.T) {
	setupTestEnv(t)
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", LoginMethod: users.LoginMethodPassword, UserManager: true,
		},
	}, "manager-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "dirk.mueller", LoginMethod: users.LoginMethodPassword},
	}, "old-exception-password")

	router := newUserManagerHTTPTestRouter(t)
	managerToken := testSessionToken(t, manager, 2*time.Hour)

	t.Run("profile edit allowed", func(t *testing.T) {
		body := `{"which":["locale"],"data":{"locale":"de"}}`
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch,
			"/api/users?username=dirk.mueller", body, managerToken, "")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("profile PATCH status=%d body=%s; want 204", rec.Code, rec.Body.String())
		}
		updated, err := state.GetUserByUsername("dirk.mueller")
		if err != nil {
			t.Fatalf("reload exception account: %v", err)
		}
		if updated.Locale != "de" {
			t.Fatalf("exception locale=%q; want de", updated.Locale)
		}
	})

	for _, field := range []string{"scopes", "permissions"} {
		t.Run("protected_"+field, func(t *testing.T) {
			body := `{"which":["` + field + `"],"data":{"` + field + `":[]}}`
			if field == "permissions" {
				body = `{"which":["permissions"],"data":{"permissions":{"share":false}}}`
			}
			rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch,
				"/api/users?username=dirk.mueller", body, managerToken, "")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s PATCH status=%d body=%s; want 403", field, rec.Code, rec.Body.String())
			}
		})
	}

	t.Run("password reset requires actor confirmation and forces next-login change", func(t *testing.T) {
		body := `{"which":["password"],"data":{"password":"Reset-managed-2026!"}}`
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch,
			"/api/users?username=dirk.mueller", body, managerToken, "manager-password")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("password PATCH status=%d body=%s; want 204", rec.Code, rec.Body.String())
		}
		updated, err := state.GetUserByUsername("dirk.mueller")
		if err != nil {
			t.Fatalf("reload exception account after password reset: %v", err)
		}
		if !updated.RequirePasswordChange {
			t.Fatal("manager-issued password reset must require a change at next login")
		}
		if err := utils.CheckPwd("Reset-managed-2026!", updated.Password); err != nil {
			t.Fatalf("new exception-account password was not persisted: %v", err)
		}
	})

	t.Run("password reset rejects missing actor confirmation", func(t *testing.T) {
		body := `{"which":["password"],"data":{"password":"Another-Reset-2026!"}}`
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch,
			"/api/users?username=dirk.mueller", body, managerToken, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("password PATCH without actor password status=%d body=%s; want 401", rec.Code, rec.Body.String())
		}
	})
}

func TestUserManagerHTTPRoutesRequireSessionAuthentication(t *testing.T) {
	setupTestEnv(t)
	router := newUserManagerHTTPTestRouter(t)

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{method: http.MethodGet, path: "/api/users"},
		{method: http.MethodPost, path: "/api/users", body: `{"data":{"username":"anonymous-created"}}`},
	} {
		t.Run(tc.method+"_"+tc.path, func(t *testing.T) {
			rec := performUserManagerHTTPTestRequest(t, router, tc.method, tc.path, tc.body, "", "")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s without a session returned %d body=%s; want 401",
					tc.method, tc.path, rec.Code, rec.Body.String())
			}
		})
	}
}

var _ = url.QueryEscape
