package web

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
)

func TestManagerProfilePreferencesPersistWithoutChangingAccess(t *testing.T) {
	for _, name := range []string{"managed.profile", "dirk.mueller"} {
		t.Run(name, func(t *testing.T) {
			setupTestEnv(t)
			setUserManagerTestSources(t)
			manager := createManagerAPITestUser(t, &users.User{FrontendUser: users.FrontendUser{
				Username: "tom", LoginMethod: users.LoginMethodPassword, UserManager: true,
			}}, "manager-password")
			owner := "tom"
			sourcePath, scopePath := "/nas-gemeinsam", "/band/chor"
			if name == "dirk.mueller" {
				owner = ""
				sourcePath, scopePath = "/nas-firma-tom", "/"
			}
			target := createManagerAPITestUser(t, &users.User{
				FrontendUser: users.FrontendUser{Username: name, ManagedBy: owner, LoginMethod: users.LoginMethodPassword},
				BackendScopes: []users.BackendScope{{Path: sourcePath, Scope: scopePath,
					Permissions: users.SourceFilePermissions{View: true, Download: true},
					Quota:       &users.ScopeQuota{ID: "profile-unchanged-quota", LimitBytes: 12345, Meter: "accounted"}}},
			}, "member-password")
			before, err := state.GetUserByID(target.ID)
			if err != nil {
				t.Fatal(err)
			}
			router := newUserManagerHTTPTestRouter(t)
			token := testSessionToken(t, manager, time.Hour)
			body := `{"which":["locale","darkMode","showToolsInSidebar","disableOnlyOfficeExt","disableQuickToggles","disableSearchOptions","hideSidebarFileActions","showSelectMultiple","promptRightCloseButton"],"data":{"locale":"de","darkMode":true,"showToolsInSidebar":false,"disableOnlyOfficeExt":"pdf","disableQuickToggles":true,"disableSearchOptions":true,"hideSidebarFileActions":true,"showSelectMultiple":true,"promptRightCloseButton":true}}`
			rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch, "/api/users?username="+name, body, token, "manager-password")
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			rec = performUserManagerHTTPTestRequest(t, router, http.MethodGet, "/api/users?username="+name, "", token, "")
			var loaded users.FrontendUser
			if rec.Code != http.StatusOK {
				t.Fatalf("reload status=%d body=%s", rec.Code, rec.Body.String())
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &loaded); err != nil {
				t.Fatal(err)
			}
			if loaded.Locale != "de" || !loaded.DarkMode || loaded.ShowToolsInSidebar || loaded.DisableOnlyOfficeExt != "pdf" || !loaded.DisableQuickToggles || !loaded.DisableSearchOptions || !loaded.HideSidebarFileActions || !loaded.ShowSelectMultiple || !loaded.PromptRightCloseButton {
				t.Fatalf("profile did not persist: %+v", loaded.NonAdminEditable)
			}
			after, err := state.GetUserByID(target.ID)
			if err != nil {
				t.Fatal(err)
			}
			if after.ID != before.ID || after.Username != before.Username || after.ManagedBy != before.ManagedBy || after.UserManager != before.UserManager || !reflect.DeepEqual(after.Permissions, before.Permissions) || !reflect.DeepEqual(after.BackendScopes, before.BackendScopes) {
				t.Fatal("profile patch changed account identity, ownership, permissions, scopes or quota")
			}
		})
	}
}

func TestManagerProfileRejectsProtectedAccountsAndFields(t *testing.T) {
	setupTestEnv(t)
	manager := createManagerAPITestUser(t, &users.User{FrontendUser: users.FrontendUser{Username: "tom", UserManager: true, LoginMethod: users.LoginMethodPassword}}, "manager-password")
	for _, name := range []string{"managed.profile", "dirk.mueller", "admin", "dirk", "fremd.test"} {
		u := &users.User{FrontendUser: users.FrontendUser{Username: name, LoginMethod: users.LoginMethodPassword}}
		if name == "managed.profile" {
			u.ManagedBy = "tom"
		}
		if name == "admin" {
			u.Permissions.Admin = true
		}
		createManagerAPITestUser(t, u, "member-password")
	}
	router := newUserManagerHTTPTestRouter(t)
	token := testSessionToken(t, manager, time.Hour)
	for _, name := range []string{"admin", "dirk", "fremd.test"} {
		t.Run(name, func(t *testing.T) {
			rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch, "/api/users?username="+name, `{"which":["locale"],"data":{"locale":"de"}}`, token, "manager-password")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
	for _, name := range []string{"managed.profile", "dirk.mueller"} {
		for _, field := range []string{"username", "managedBy", "managedSources", "userManager", "permissions", "toolAccess", "lockPassword", "otpEnabled", "deleteWithoutConfirming", "debugOffice", "newFileTemplate"} {
			if name == "managed.profile" && field == "permissions" {
				continue
			} // Existing delegated permission policy is tested separately.
			t.Run(name+"/"+field, func(t *testing.T) {
				before, _ := state.GetUserByUsername(name)
				values := map[string]any{"username": "renamed.profile", "managedBy": "tom", "managedSources": []string{"Dirk"}, "userManager": true, "permissions": map[string]bool{"admin": true}, "toolAccess": map[string]bool{}, "lockPassword": true, "otpEnabled": true, "deleteWithoutConfirming": true, "debugOffice": true, "newFileTemplate": []string{"x"}}
				body, _ := json.Marshal(map[string]any{"which": []string{"locale", field}, "data": map[string]any{"locale": "fr", field: values[field]}})
				rec := performUserManagerHTTPTestRequest(t, router, http.MethodPatch, "/api/users?username="+name, string(body), token, "manager-password")
				if rec.Code != http.StatusForbidden {
					t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
				}
				after, _ := state.GetUserByUsername(name)
				if !reflect.DeepEqual(before, after) {
					t.Fatal("rejected mixed patch partially changed the account")
				}
			})
		}
	}
}
