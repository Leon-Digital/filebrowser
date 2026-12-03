package web

import (
	"net/http"
	"testing"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

func TestManagerCreateRejectsPrivilegeAddedByEnforcedDefaults(t *testing.T) {
	for _, privilege := range []string{"api", "realtime"} {
		t.Run(privilege, func(t *testing.T) {
			setupTestEnv(t)
			setUserManagerTestSources(t)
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
			defaults := state.EffectiveUserDefaults()
			defaults.Account.Permissions.Api = privilege == "api"
			defaults.Account.Permissions.Realtime = privilege == "realtime"
			state.SetEffectiveUserDefaultsForTest(t, defaults)
			if err := state.PatchUserDefaultsEnforced([]byte(`{"account":{"permissions":{"` + privilege + `":true}}}`)); err != nil {
				t.Fatal(err)
			}
			router := newUserManagerHTTPTestRouter(t)
			token := testSessionToken(t, manager, time.Hour)
			body := `{"data":{"username":"blocked-default","password":"initial-password","loginMethod":"password","scopes":[{"name":"Gemeinsam","scope":"/band/chor","permissions":{"view":true}}]}}`
			rec := performUserManagerHTTPTestRequest(t, router, http.MethodPost, "/api/users", body, token, "manager-password")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("enforced %s: status=%d body=%s; want 403", privilege, rec.Code, rec.Body.String())
			}
			if _, err := state.GetUserByUsername("blocked-default"); err == nil {
				t.Fatal("rejected account was persisted")
			}
		})
	}
}

func TestManagerCreateFinalPolicyRejectsWidenedSourcePermissions(t *testing.T) {
	setUserManagerTestSources(t)
	manager := &users.User{
		FrontendUser: users.FrontendUser{Username: "tom", UserManager: true, ManagedSources: []string{"Gemeinsam"}},
		BackendScopes: []users.BackendScope{{
			Path: "/nas-gemeinsam", Scope: "/band",
			Permissions: users.SourceFilePermissions{View: true},
		}},
	}
	final := &users.User{
		FrontendUser: users.FrontendUser{Username: "member", ManagedBy: "tom"},
		BackendScopes: []users.BackendScope{{
			Path: "/nas-gemeinsam", Scope: "/band/chor",
			Permissions: users.SourceFilePermissions{View: true},
		}},
	}
	settings.ApplyEnforcedSourcePermissionsFrom(final,
		users.SourceFilePermissions{Modify: true}, settings.SourceFilePermissionsEnforcement{Modify: true})
	if err := validateUserManagerScopes(manager, final.GetFrontendScopes()); err == nil {
		t.Fatal("post-default source permissions exceeded the manager's permissions")
	}
}

func TestNamedApiTokensDoNotInheritUserManagement(t *testing.T) {
	setupTestEnv(t)
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", LoginMethod: users.LoginMethodPassword,
			UserManager: true, ManagedSources: []string{"Gemeinsam"},
		},
	}, "manager-password")
	createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "managed", ManagedBy: "tom"},
	}, "member-password")
	router := newUserManagerHTTPTestRouter(t)
	for _, minimal := range []bool{false, true} {
		name := "capped"
		if minimal {
			name = "minimal"
		}
		t.Run(name, func(t *testing.T) {
			token := registerApiToken(t, manager, name, users.Permissions{}, minimal, nil)
			rec := performUserManagerHTTPTestRequest(t, router, http.MethodGet,
				"/api/users?username=managed", "", token, "")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("named token read status=%d body=%s; want 403", rec.Code, rec.Body.String())
			}
			rec = performUserManagerHTTPTestRequest(t, router, http.MethodPatch,
				"/api/users?username=managed", `{"which":["locale"],"data":{"locale":"de"}}`, token, "manager-password")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("named token patch status=%d body=%s; want 403", rec.Code, rec.Body.String())
			}
		})
	}
	// Clearing capabilities on a request copy must not demote the stored account.
	session := testSessionToken(t, manager, time.Hour)
	rec := performUserManagerHTTPTestRequest(t, router, http.MethodGet,
		"/api/users?username=managed", "", session, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("session read status=%d body=%s; want 200", rec.Code, rec.Body.String())
	}
}
