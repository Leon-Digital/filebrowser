package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

func newUserManagerHTTPTestRouter(t *testing.T) http.Handler {
	t.Helper()

	oldBaseURL := settings.Config.Http.BaseURL
	oldDisableWebDAV := settings.Config.Http.DisableWebDAV
	settings.Config.Http.BaseURL = "/"
	settings.Config.Http.DisableWebDAV = true
	t.Cleanup(func() {
		settings.Config.Http.BaseURL = oldBaseURL
		settings.Config.Http.DisableWebDAV = oldDisableWebDAV
	})

	router := http.NewServeMux()
	api := http.NewServeMux()
	publicRoutes := http.NewServeMux()
	publicAPI := http.NewServeMux()
	configureHTTPRouter(router, api, publicRoutes, publicAPI)
	return router
}

func performUserManagerHTTPTestRequest(
	t *testing.T,
	handler http.Handler,
	method, target, body, token, actorPassword string,
) *httptest.ResponseRecorder {
	t.Helper()

	var requestBody *strings.Reader
	if body == "" {
		requestBody = strings.NewReader("")
	} else {
		requestBody = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, requestBody)
	if token != "" {
		req.AddCookie(&http.Cookie{Name: "filebrowser_quantum_jwt", Value: token})
	}
	if actorPassword != "" {
		req.Header.Set("X-Password", url.QueryEscape(actorPassword))
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestUserManagerHTTPRoutesEnforceAuthenticationAndScopedAuthorization(t *testing.T) {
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
			Username: "tom", LoginMethod: users.LoginMethodPassword,
			UserManager: true, ManagedSources: []string{"Gemeinsam"},
		},
		BackendScopes: []users.BackendScope{{
			Path: "/nas-gemeinsam", Scope: "/band",
			Permissions: users.SourceFilePermissions{View: true, Download: true},
		}},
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
	member := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "member"},
	}, "member-password")

	router := newUserManagerHTTPTestRouter(t)
	managerToken := testSessionToken(t, manager, 2*time.Hour)
	memberToken := testSessionToken(t, member, 2*time.Hour)

	t.Run("manager list is scoped", func(t *testing.T) {
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodGet, "/api/users", "", managerToken, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/users status=%d body=%s; want 200", rec.Code, rec.Body.String())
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
			t.Fatalf("manager should see the owned account and exception; got %#v", seen)
		}
		if seen["tom"] || seen["dirk-owned"] || seen["member"] {
			t.Fatalf("manager must not see self or unassigned accounts; got %#v", seen)
		}
	})

	t.Run("manager may read the explicit exception", func(t *testing.T) {
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodGet, "/api/users?username=dirk.mueller", "", managerToken, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET exception status=%d body=%s; want 200", rec.Code, rec.Body.String())
		}
	})

	t.Run("manager cannot read an unassigned account", func(t *testing.T) {
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodGet, "/api/users?username=dirk-owned", "", managerToken, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET unassigned status=%d body=%s; want 403", rec.Code, rec.Body.String())
		}
	})

	t.Run("manager can create an owned account through the registered route", func(t *testing.T) {
		body := `{"data":{"username":"created-by-tom","password":"initial-password","loginMethod":"password","scopes":[{"name":"Gemeinsam","scope":"/band/chor","permissions":{"view":true,"download":true}}]}}`
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodPost, "/api/users", body, managerToken, "manager-password")
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /api/users status=%d body=%s; want 201", rec.Code, rec.Body.String())
		}
		created, err := state.GetUserByUsername("created-by-tom")
		if err != nil {
			t.Fatalf("load manager-created account: %v", err)
		}
		if created.ManagedBy != "tom" || !created.RequirePasswordChange {
			t.Fatalf("created account ownership/password policy: managedBy=%q requirePasswordChange=%v",
				created.ManagedBy, created.RequirePasswordChange)
		}
		if created.UserManager || created.Permissions.Admin || created.Permissions.Api || created.Permissions.Realtime {
			t.Fatal("manager-created account unexpectedly received elevated privileges")
		}
		if len(created.BackendScopes) != 1 || created.BackendScopes[0].Path != "/nas-gemeinsam" || created.BackendScopes[0].Scope != "/band/chor" {
			t.Fatalf("manager-created account has unexpected scopes: %#v", created.BackendScopes)
		}
	})

	t.Run("exception deletion requires actor password confirmation", func(t *testing.T) {
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodDelete, "/api/users?username=dirk.mueller", "", managerToken, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("DELETE exception status=%d body=%s; want 401", rec.Code, rec.Body.String())
		}
		if _, err := state.GetUserByUsername("dirk.mueller"); err != nil {
			t.Fatalf("exception account should remain after rejected deletion: %v", err)
		}
	})

	t.Run("manager can delete an account assigned to them", func(t *testing.T) {
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodDelete, "/api/users?username=managed", "", managerToken, "manager-password")
		if rec.Code != http.StatusOK {
			t.Fatalf("DELETE owned account status=%d body=%s; want 200", rec.Code, rec.Body.String())
		}
		if _, err := state.GetUserByUsername("managed"); err == nil {
			t.Fatal("owned account still exists after successful deletion")
		}
	})

	t.Run("ordinary user cannot use manager routes", func(t *testing.T) {
		body := `{"data":{"username":"created-by-member","password":"initial-password","loginMethod":"password","scopes":[{"name":"Gemeinsam","scope":"/band/chor","permissions":{"view":true}}]}}`
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodPost, "/api/users", body, memberToken, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("ordinary-user POST status=%d body=%s; want 403", rec.Code, rec.Body.String())
		}
		rec = performUserManagerHTTPTestRequest(t, router, http.MethodGet, "/api/users?username=dirk.mueller", "", memberToken, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("ordinary-user GET other account status=%d body=%s; want 403", rec.Code, rec.Body.String())
		}
	})
}

func TestUserManagerHTTPRoutesDenyGlobalAdministration(t *testing.T) {
	setupTestEnv(t)
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", LoginMethod: users.LoginMethodPassword, UserManager: true,
		},
	}, "manager-password")
	router := newUserManagerHTTPTestRouter(t)
	token := testSessionToken(t, manager, 2*time.Hour)

	for _, path := range []string{
		"/api/settings",
		"/api/settings/config",
		"/api/settings/source",
		"/api/settings/user-defaults",
		"/api/settings/share-defaults",
		"/api/settings/tool-access-defaults",
		"/api/access/groups",
		"/api/quotas",
	} {
		t.Run(path, func(t *testing.T) {
			rec := performUserManagerHTTPTestRequest(t, router, http.MethodGet, path, "", token, "")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("GET %s status=%d body=%s; want 403", path, rec.Code, rec.Body.String())
			}
		})
	}
}

// Verify rejection at the registered HTTP routes, not only in the policy helpers.
// Use an assigned target so a failure cannot be explained by ownership alone.
func TestUserManagerHTTPMutationRequiresValidSessionAndConfirmation(t *testing.T) {
	setupTestEnv(t)
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", LoginMethod: users.LoginMethodPassword, UserManager: true,
		},
	}, "manager-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "managed", LoginMethod: users.LoginMethodPassword, ManagedBy: "tom",
		},
	}, "original-password")
	router := newUserManagerHTTPTestRouter(t)
	token := testSessionToken(t, manager, 2*time.Hour)
	const target = "/api/users?username=managed"
	const reset = `{"which":["password"],"data":{"password":"new-password"}}`

	for _, tc := range []struct {
		name, method, body, session, password string
	}{
		{"anonymous patch", http.MethodPatch, reset, "", "manager-password"},
		{"anonymous delete", http.MethodDelete, "", "", "manager-password"},
		{"invalid session patch", http.MethodPatch, reset, "invalid-token", "manager-password"},
		{"invalid session delete", http.MethodDelete, "", "invalid-token", "manager-password"},
		{"missing password patch", http.MethodPatch, reset, token, ""},
		{"missing password delete", http.MethodDelete, "", token, ""},
		{"wrong password patch", http.MethodPatch, reset, token, "wrong-password"},
		{"wrong password delete", http.MethodDelete, "", token, "wrong-password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := performUserManagerHTTPTestRequest(t, router, tc.method, target, tc.body, tc.session, tc.password)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status=%d body=%s; want 401", rec.Code, rec.Body.String())
			}
			updated, err := state.GetUserByUsername("managed")
			if err != nil {
				t.Fatalf("rejected mutation removed target: %v", err)
			}
			if updated.ManagedBy != "tom" {
				t.Fatalf("rejected mutation changed owner: %q", updated.ManagedBy)
			}
			if err := utils.CheckPwd("original-password", updated.Password); err != nil {
				t.Fatal("rejected mutation changed target password")
			}
		})
	}
}
