package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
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

func TestManagerScopeDelegationHonorsPathAccessRules(t *testing.T) {
	for _, tc := range []struct {
		name, denied string
		group        bool
		wantDenied   bool
	}{
		{"root", "/band", false, true},
		{"child", "/band/private", false, true},
		{"mixed case child", "/BAND/Private", false, true},
		{"child group deny", "/band/private", true, true},
		{"unrelated sibling", "/band-other", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupTestEnv(t)
			setUserManagerTestSources(t)
			manager := &users.User{
				FrontendUser: users.FrontendUser{Username: "tom", UserManager: true, ManagedSources: []string{"Gemeinsam"}},
				BackendScopes: []users.BackendScope{{
					Path: "/nas-gemeinsam", Scope: "/band",
					Permissions: users.SourceFilePermissions{View: true},
				}},
			}
			path := utils.IndexPathFromNormalized(tc.denied, true)
			if tc.group {
				if err := state.AddUserToGroup("limited", "tom"); err != nil {
					t.Fatal(err)
				}
				if err := state.DenyGroup("/nas-gemeinsam", path, "limited"); err != nil {
					t.Fatal(err)
				}
			} else if err := state.DenyUser("/nas-gemeinsam", path, "tom"); err != nil {
				t.Fatal(err)
			}
			err := validateUserManagerScopes(manager, []users.FrontendScope{{
				Name: "Gemeinsam", Scope: "/band", Permissions: &users.SourceFilePermissions{View: true},
			}})
			if (err != nil) != tc.wantDenied {
				t.Fatalf("delegation error=%v; want denied=%v", err, tc.wantDenied)
			}
		})
	}
}

func TestManagerMutationsRecheckRevokedActorAtWrite(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			setupTestEnv(t)
			setUserManagerTestSources(t)
			stale := createManagerAPITestUser(t, &users.User{
				FrontendUser: users.FrontendUser{Username: "tom", LoginMethod: users.LoginMethodPassword,
					UserManager: true, ManagedSources: []string{"Gemeinsam"}},
				BackendScopes: []users.BackendScope{{Path: "/nas-gemeinsam", Scope: "/band",
					Permissions: users.SourceFilePermissions{View: true}}},
			}, "manager-password")
			createManagerAPITestUser(t, &users.User{
				FrontendUser: users.FrontendUser{Username: "managed", ManagedBy: "tom"},
			}, "member-password")
			revoked := *stale
			revoked.UserManager = false
			if err := state.UpdateUser(&revoked, "", "userManager"); err != nil {
				t.Fatal(err)
			}
			body := `{"which":["locale"],"data":{"locale":"de"}}`
			if method == http.MethodPost {
				body = `{"data":{"username":"new-member","password":"initial-password","loginMethod":"password","scopes":[{"name":"Gemeinsam","scope":"/band","permissions":{"view":true}}]}}`
			}
			req := httptest.NewRequest(method, "/api/users?username=managed", strings.NewReader(body))
			req.Header.Set("X-Password", "manager-password")
			handler := userPatchHandler
			if method == http.MethodPost {
				handler = usersPostHandler
			} else if method == http.MethodDelete {
				handler = userDeleteHandler
			}
			status, err := handler(httptest.NewRecorder(), req, &Context{User: stale})
			if status != http.StatusForbidden {
				t.Fatalf("stale actor %s status=%d err=%v; want 403", method, status, err)
			}
			if _, err := state.GetUserByUsername("managed"); err != nil {
				t.Fatal("existing account was deleted")
			}
			if _, err := state.GetUserByUsername("new-member"); err == nil {
				t.Fatal("revoked actor created an account")
			}
		})
	}
}

func TestManagerMutationGuardSeesPromotedTarget(t *testing.T) {
	setupTestEnv(t)
	manager := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "tom", UserManager: true},
	}, "manager-password")
	stale := createManagerAPITestUser(t, &users.User{
		FrontendUser: users.FrontendUser{Username: "managed", ManagedBy: "tom"},
	}, "member-password")
	promoted := *stale
	promoted.Permissions.Admin = true
	if err := state.UpdateUser(&promoted, "", "permissions"); err != nil {
		t.Fatal(err)
	}
	guard := func(actor, target *users.User) error {
		if !userManagerCanAccessTarget(actor, target) {
			return fmt.Errorf("target is no longer manageable")
		}
		return nil
	}
	if err := state.UpdateUserPreservingScopeQuotasAsActor(stale, "new-password", manager.ID, guard, "password"); err == nil {
		t.Fatal("manager changed a promoted administrator's password")
	}
	if err := state.DeleteUserAsActor(stale.ID, manager.ID, guard); err == nil {
		t.Fatal("manager deleted a promoted administrator")
	}
}
