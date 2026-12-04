package web

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

func TestUserManagerHTTPExceptionAllowsScopedAccountManagement(t *testing.T) {
	setupTestEnv(t)
	setUserManagerTestSources(t)
	previousSources := settings.Config.Server.Sources
	tempSourceRoot := t.TempDir()
	settings.Config.Server.Sources = []*settings.Source{
		{Path: filepath.Join(tempSourceRoot, "nas-tom"), Name: "Tom", Config: settings.SourceConfig{DefaultUserScope: "/"}},
		{Path: filepath.Join(tempSourceRoot, "nas-gemeinsam"), Name: "Gemeinsam", Config: settings.SourceConfig{DefaultUserScope: "/"}},
		{Path: filepath.Join(tempSourceRoot, "nas-firma-tom"), Name: "Firma (Tom)", Config: settings.SourceConfig{DefaultUserScope: "/"}},
		{Path: filepath.Join(tempSourceRoot, "nas-dirk"), Name: "Dirk", Config: settings.SourceConfig{DefaultUserScope: "/"}},
		{Path: filepath.Join(tempSourceRoot, "folder"), Name: "folder", Config: settings.SourceConfig{DefaultUserScope: "/"}},
	}
	t.Cleanup(func() { settings.Config.Server.Sources = previousSources })

	full := users.SourceFilePermissions{View: true, Download: true, Modify: true, Create: true, Delete: true}
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", LoginMethod: users.LoginMethodPassword, UserManager: true,
			ManagedSources: []string{"Gemeinsam"},
		},
		BackendScopes: []users.BackendScope{
			{Path: "/nas-tom", Scope: "/", Permissions: full},
			{Path: "/nas-gemeinsam", Scope: "/band", Permissions: full},
			{Path: "/nas-firma-tom", Scope: "/", Permissions: full},
		},
	}, "manager-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "dirk.mueller", LoginMethod: users.LoginMethodPassword,
			Permissions: users.Permissions{Api: true, Realtime: true},
		},
		BackendScopes: []users.BackendScope{{
			Path: "/nas-firma-tom", Scope: "/",
			Permissions: users.SourceFilePermissions{View: true, Download: true},
		}},
	}, "old-exception-password")
	otherManager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "other-manager", LoginMethod: users.LoginMethodPassword, UserManager: true},
	}, "other-password")

	router := newUserManagerHTTPTestRouter(t)
	managerToken := testSessionToken(t, manager, 2*time.Hour)
	otherManagerToken := testSessionToken(t, otherManager, 2*time.Hour)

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

	permissionsJSON := `{"view":true,"download":true,"modify":true,"create":true,"delete":true}`
	scopesBody := `{"which":["scopes"],"data":{"scopes":[
		{"name":"Tom","scope":"/team","permissions":` + permissionsJSON + `},
		{"name":"Gemeinsam","scope":"/band/chor","permissions":` + permissionsJSON + `},
		{"name":"Firma (Tom)","scope":"/firma","permissions":` + permissionsJSON + `}
	]}}`
	t.Run("approved sources paths and all file permissions persist", func(t *testing.T) {
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch,
			"/api/users?username=dirk.mueller", scopesBody, managerToken, "manager-password")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("scopes PATCH status=%d body=%s; want 204", rec.Code, rec.Body.String())
		}
		updated, err := state.GetUserByUsername("dirk.mueller")
		if err != nil {
			t.Fatalf("reload exception account after scope update: %v", err)
		}
		if len(updated.BackendScopes) != 3 {
			t.Fatalf("got %d backend scopes, want 3: %#v", len(updated.BackendScopes), updated.BackendScopes)
		}
		want := map[string]string{
			"/nas-tom":       "/team",
			"/nas-gemeinsam": "/band/chor",
			"/nas-firma-tom": "/firma",
		}
		for _, scope := range updated.BackendScopes {
			if expected, ok := want[scope.Path]; !ok || scope.Scope != expected {
				t.Fatalf("unexpected scope after update: %#v", scope)
			}
			p := scope.Permissions
			if !p.View || !p.Download || !p.Modify || !p.Create || !p.Delete || !p.Configured {
				t.Fatalf("source %q permissions=%+v, want all five file permissions configured", scope.Path, p)
			}
		}
	})

	for _, forbidden := range []string{"Dirk", "folder"} {
		t.Run("rejects_"+forbidden+"_source", func(t *testing.T) {
			body := `{"which":["scopes"],"data":{"scopes":[{"name":"` + forbidden + `","scope":"/","permissions":` + permissionsJSON + `}]}}`
			rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch,
				"/api/users?username=dirk.mueller", body, managerToken, "manager-password")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s source PATCH status=%d body=%s; want 403", forbidden, rec.Code, rec.Body.String())
			}
			updated, err := state.GetUserByUsername("dirk.mueller")
			if err != nil {
				t.Fatal(err)
			}
			if len(updated.BackendScopes) != 3 {
				t.Fatalf("rejected %s source patch partially changed scopes: %#v", forbidden, updated.BackendScopes)
			}
		})
	}

	t.Run("global administrator API and realtime rights remain locked", func(t *testing.T) {
		body := `{"which":["permissions"],"data":{"permissions":{"admin":true,"api":true,"realtime":true}}}`
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch,
			"/api/users?username=dirk.mueller", body, managerToken, "manager-password")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("global permissions PATCH status=%d body=%s; want 403", rec.Code, rec.Body.String())
		}
		unchanged, err := state.GetUserByUsername("dirk.mueller")
		if err != nil {
			t.Fatal(err)
		}
		if unchanged.Permissions.Admin || !unchanged.Permissions.Api || !unchanged.Permissions.Realtime {
			t.Fatalf("rejected global permission patch changed stored privileges: %+v", unchanged.Permissions)
		}
	})

	t.Run("partial permissions patch preserves omitted global privileges", func(t *testing.T) {
		before, err := state.GetUserByUsername("dirk.mueller")
		if err != nil {
			t.Fatal(err)
		}
		body := `{"which":["permissions"],"data":{"permissions":{"share":false}}}`
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch,
			"/api/users?username=dirk.mueller", body, managerToken, "manager-password")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("partial permissions PATCH status=%d body=%s; want 204", rec.Code, rec.Body.String())
		}
		after, err := state.GetUserByUsername("dirk.mueller")
		if err != nil {
			t.Fatal(err)
		}
		if after.Permissions.Admin != before.Permissions.Admin ||
			after.Permissions.Api != before.Permissions.Api ||
			after.Permissions.Realtime != before.Permissions.Realtime {
			t.Fatalf("partial permissions PATCH changed protected privileges: before=%+v after=%+v",
				before.Permissions, after.Permissions)
		}
	})

	for _, field := range []string{"api", "realtime"} {
		t.Run("cannot remove existing "+field+" privilege", func(t *testing.T) {
			body := `{"which":["permissions"],"data":{"permissions":{"` + field + `":false}}}`
			rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch,
				"/api/users?username=dirk.mueller", body, managerToken, "manager-password")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s privilege PATCH status=%d body=%s; want 403", field, rec.Code, rec.Body.String())
			}
			after, err := state.GetUserByUsername("dirk.mueller")
			if err != nil {
				t.Fatal(err)
			}
			if field == "api" && !after.Permissions.Api {
				t.Fatal("API privilege was removed by the manager")
			}
			if field == "realtime" && !after.Permissions.Realtime {
				t.Fatal("realtime privilege was removed by the manager")
			}
		})
	}

	t.Run("other manager cannot read edit or delete the exception", func(t *testing.T) {
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodGet,
			"/api/users?username=dirk.mueller", "", otherManagerToken, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("other manager GET status=%d body=%s; want 403", rec.Code, rec.Body.String())
		}
		rec = performUserManagerHTTPTestRequest(t, router, http.MethodPatch,
			"/api/users?username=dirk.mueller", `{"which":["locale"],"data":{"locale":"fr"}}`, otherManagerToken, "other-password")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("other manager PATCH status=%d body=%s; want 403", rec.Code, rec.Body.String())
		}
		rec = performUserManagerHTTPTestRequest(t, router, http.MethodDelete,
			"/api/users?username=dirk.mueller", "", otherManagerToken, "other-password")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("other manager DELETE status=%d body=%s; want 403", rec.Code, rec.Body.String())
		}
	})

	t.Run("delete requires password confirmation and then succeeds", func(t *testing.T) {
		rec := performUserManagerHTTPTestRequest(t, router, http.MethodDelete,
			"/api/users?username=dirk.mueller", "", managerToken, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("DELETE without password status=%d body=%s; want 401", rec.Code, rec.Body.String())
		}
		if _, err := state.GetUserByUsername("dirk.mueller"); err != nil {
			t.Fatalf("account was deleted without confirmation: %v", err)
		}
		rec = performUserManagerHTTPTestRequest(t, router, http.MethodDelete,
			"/api/users?username=dirk.mueller", "", managerToken, "manager-password")
		if rec.Code != http.StatusOK {
			t.Fatalf("DELETE with confirmation status=%d body=%s; want 200", rec.Code, rec.Body.String())
		}
		if _, err := state.GetUserByUsername("dirk.mueller"); err == nil {
			t.Fatal("exception account still exists after authorized deletion")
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
