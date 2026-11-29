package web

import (
	"encoding/json"
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
)

func TestScopePathWithin(t *testing.T) {
	tests := []struct {
		name, parent, child string
		want                bool
	}{
		{"same root", "/", "/", true},
		{"root contains child", "/", "/band", true},
		{"parent contains child", "/band", "/band/chor", true},
		{"same path", "/band", "/band", true},
		{"sibling rejected", "/band", "/chor", false},
		{"prefix sibling rejected", "/band", "/band-old", false},
		{"traversal rejected", "/band", "/band/../private", false},
		{"backslash rejected", "/band", "/band\\private", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := scopePathWithin(tt.parent, tt.child); got != tt.want {
				t.Fatalf("scopePathWithin(%q, %q) = %v, want %v", tt.parent, tt.child, got, tt.want)
			}
		})
	}
}

func TestValidateManagerCreatePayloadRejectsProtectedFields(t *testing.T) {
	blocked := []string{
		"id", "version", "perm", "backendScopes", "backendSourcePermissions",
		"sourcePermissions", "tokens", "apiKeys", "totpSecret", "totpNonce",
		"passkeyCredentials", "pinnedItems", "declinedDefaultSources", "effectiveToolAccess",
		"lockPassword", "disableSettings", "disableUpdateNotifications", "showAdvancedProfile",
		"userManager", "managedBy", "managedSources",
	}
	for _, field := range blocked {
		t.Run(field, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{
				"data": map[string]any{
					"username": "managed",
					field:     map[string]any{},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := validateManagerCreatePayload(body); err == nil {
				t.Fatalf("expected protected field %q to be rejected", field)
			}
		})
	}
}

func TestValidateManagerCreatePayloadRestrictsLoginAndOTP(t *testing.T) {
	for _, tc := range []struct {
		name string
		data map[string]any
	}{
		{"proxy login", map[string]any{"loginMethod": "proxy"}},
		{"OIDC login", map[string]any{"loginMethod": "oidc"}},
		{"OTP enabled", map[string]any{"otpEnabled": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := map[string]any{"username": "managed"}
			for k, v := range tc.data {
				data[k] = v
			}
			body, err := json.Marshal(map[string]any{"data": data})
			if err != nil {
				t.Fatal(err)
			}
			if err := validateManagerCreatePayload(body); err == nil {
				t.Fatal("expected restricted account setting to be rejected")
			}
		})
	}
	body := []byte(`{"data":{"username":"managed","loginMethod":"password","otpEnabled":false}}`)
	if err := validateManagerCreatePayload(body); err != nil {
		t.Fatalf("safe password account payload rejected: %v", err)
	}
}

func TestUserManagerExceptionForDirkMueller(t *testing.T) {
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username:   "tom",
			UserManager: true,
		},
	}
	dirkMueller := &users.User{
		ID: 22,
		FrontendUser: users.FrontendUser{
			Username: "dirk.mueller",
		},
	}
	if !userManagerCanAccessTarget(manager, dirkMueller) {
		t.Fatal("Tom should be able to access the dirk.mueller account")
	}
	if userManagerOwnsTarget(manager, dirkMueller) {
		t.Fatal("the exception account must not become a Tom-owned account")
	}

	other := &users.User{FrontendUser: users.FrontendUser{Username: "dirk"}}
	if userManagerCanAccessTarget(manager, other) {
		t.Fatal("Tom must not access Dirk's other accounts")
	}
	admin := &users.User{FrontendUser: users.FrontendUser{Username: "dirk.mueller", Permissions: users.Permissions{Admin: true}}}
	if userManagerCanAccessTarget(manager, admin) {
		t.Fatal("the exception must not grant access to an administrator account")
	}
}

func TestValidateManagerPatchLocksDirkMuellerAccess(t *testing.T) {
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username:   "tom",
			UserManager: true,
			Permissions: users.Permissions{Share: true},
		},
	}
	target := &users.User{FrontendUser: users.FrontendUser{Username: "dirk.mueller"}}
	for _, field := range []string{"scopes", "permissions", "sourcePermissions", "otpEnabled", "loginMethod", "lockPassword"} {
		t.Run("rejects_"+field, func(t *testing.T) {
			req := &UserRequest{Which: []string{field}}
			if err := validateManagerPatch(manager, target, req); err == nil {
				t.Fatalf("expected field %q to be rejected", field)
			}
		})
	}
	passwordReset := &UserRequest{Which: []string{"password"}}
	if err := validateManagerPatch(manager, target, passwordReset); err != nil {
		t.Fatalf("password reset should be allowed for the exception account: %v", err)
	}
	if !passwordReset.User.RequirePasswordChange {
		t.Fatal("manager-issued password resets must require a change at next login")
	}
	foundRequireChange := false
	for _, field := range passwordReset.Which {
		if field == "requirePasswordChange" {
			foundRequireChange = true
		}
	}
	if !foundRequireChange {
		t.Fatal("password reset must persist requirePasswordChange")
	}
	if err := validateManagerPatch(manager, target, &UserRequest{Which: []string{"locale"}}); err != nil {
		t.Fatalf("ordinary profile editing should be allowed for the exception account: %v", err)
	}
}

func TestValidateManagerGlobalPermissions(t *testing.T) {
	manager := &users.User{FrontendUser: users.FrontendUser{Permissions: users.Permissions{Share: false}}}
	for _, p := range []users.Permissions{
		{Admin: true},
		{Api: true},
		{Realtime: true},
		{Share: true},
		{View: true},
		{Download: true},
		{Modify: true},
		{Create: true},
		{Delete: true},
	} {
		if err := validateManagerGlobalPermissions(manager, p); err == nil {
			t.Fatalf("expected privileged permissions %+v to be rejected", p)
		}
	}
	if err := validateManagerGlobalPermissions(manager, users.Permissions{}); err != nil {
		t.Fatalf("deny-all global permissions should be allowed: %v", err)
	}
}

func setUserManagerTestSources(t *testing.T) {
	t.Helper()
	previous := users.GetSourceConfig()
	sources := map[string]users.SourceInfo{
		"/nas-gemeinsam": {Path: "/nas-gemeinsam", Name: "Gemeinsam", DefaultUserScope: "/"},
		"/nas-firma-tom": {Path: "/nas-firma-tom", Name: "Firma (Tom)", DefaultUserScope: "/"},
		"/folder":        {Path: "/folder", Name: "folder", DefaultUserScope: "/"},
	}
	byName := map[string]users.SourceInfo{}
	for _, source := range sources {
		byName[source.Name] = source
	}
	users.SetSourceConfig(&users.SourceConfigProvider{
		GetSourceByPath: func(path string) (users.SourceInfo, bool) {
			source, ok := sources[path]
			return source, ok
		},
		GetSourceByName: func(name string) (users.SourceInfo, bool) {
			source, ok := byName[name]
			return source, ok
		},
		GetAllSources: func() []users.SourceInfo {
			return []users.SourceInfo{sources["/nas-gemeinsam"], sources["/nas-firma-tom"], sources["/folder"]}
		},
	})
	t.Cleanup(func() { users.SetSourceConfig(previous) })
}

func TestValidateUserManagerScopes(t *testing.T) {
	setUserManagerTestSources(t)
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username:       "tom",
			UserManager:    true,
			ManagedSources: []string{"Gemeinsam", "Firma (Tom)"},
		},
		BackendScopes: []users.BackendScope{
			{Path: "/nas-gemeinsam", Scope: "/band", Permissions: users.SourceFilePermissions{View: true, Download: true}},
			{Path: "/nas-firma-tom", Scope: "/", Permissions: users.SourceFilePermissions{View: true, Download: true, Modify: true, Create: true, Delete: true}},
		},
	}
	perms := &users.SourceFilePermissions{View: true, Download: true}
	if err := validateUserManagerScopes(manager, []users.FrontendScope{{Name: "Gemeinsam", Scope: "/band/chor", Permissions: perms}}); err != nil {
		t.Fatalf("valid narrower scope rejected: %v", err)
	}

	tests := []struct {
		name  string
		scope users.FrontendScope
	}{
		{"unassigned source", users.FrontendScope{Name: "not assigned", Scope: "/", Permissions: perms}},
		{"outside own scope", users.FrontendScope{Name: "Gemeinsam", Scope: "/private", Permissions: perms}},
		{"excess file permission", users.FrontendScope{Name: "Gemeinsam", Scope: "/band/chor", Permissions: &users.SourceFilePermissions{View: true, Download: true, Modify: true}}},
		{"quota", users.FrontendScope{Name: "Gemeinsam", Scope: "/band/chor", Permissions: perms, Quota: &users.ScopeQuota{LimitBytes: 1024}}},
		{"normalized traversal", users.FrontendScope{Name: "Gemeinsam", Scope: "/band/../band/chor", Permissions: perms}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateUserManagerScopes(manager, []users.FrontendScope{tt.scope}); err == nil {
				t.Fatal("expected scope assignment to be rejected")
			}
		})
	}
}

func TestValidateUserManagerScopesAlwaysRejectsFolder(t *testing.T) {
	setUserManagerTestSources(t)
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username:       "tom",
			UserManager:    true,
			ManagedSources: []string{"folder"},
		},
		BackendScopes: []users.BackendScope{
			{Path: "/folder", Scope: "/", Permissions: users.SourceFilePermissions{View: true, Download: true}},
		},
	}
	perms := &users.SourceFilePermissions{View: true, Download: true}
	if err := validateUserManagerScopes(manager, []users.FrontendScope{{Name: "folder", Scope: "/", Permissions: perms}}); err == nil {
		t.Fatal("the test source /folder must never be assignable by a user manager")
	}
}

func TestValidateManagerCreateRequiresPassword(t *testing.T) {
	manager := &users.User{FrontendUser: users.FrontendUser{Username: "tom", UserManager: true}}
	target := &users.User{FrontendUser: users.FrontendUser{Username: "new-account"}}
	if err := validateManagerCreate(manager, target); err == nil {
		t.Fatal("manager-created password accounts must require a non-empty password")
	}
}

func TestValidateManagerCreatePreservesAdminAccountDefaults(t *testing.T) {
	setUserManagerTestSources(t)
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username:       "tom",
			UserManager:    true,
			ManagedSources: []string{"Gemeinsam"},
		},
		BackendScopes: []users.BackendScope{
			{Path: "/nas-gemeinsam", Scope: "/band", Permissions: users.SourceFilePermissions{View: true, Download: true}},
		},
	}
	target := &users.User{
		FrontendUser: users.FrontendUser{
			Username:                  "new-account",
			Password:                  "some-password",
			LockPassword:              true,
			DisableSettings:           true,
			DisableUpdateNotifications: true,
			ShowAdvancedProfile:       true,
			FrontendScopes: []users.FrontendScope{{
				Name: "Gemeinsam", Scope: "/band/chor",
				Permissions: &users.SourceFilePermissions{View: true, Download: true},
			}},
		},
	}
	if err := validateManagerCreate(manager, target); err != nil {
		t.Fatalf("server-prefilled account defaults must not block manager creation: %v", err)
	}
	if !target.LockPassword || !target.DisableSettings || !target.DisableUpdateNotifications || !target.ShowAdvancedProfile {
		t.Fatal("manager validation unexpectedly overwrote administrator account defaults")
	}
}

func TestValidateManagerCreateAppliesSafeAccountDefaults(t *testing.T) {
	setUserManagerTestSources(t)
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username:       "tom",
			UserManager:    true,
			ManagedSources: []string{"Gemeinsam"},
		},
		BackendScopes: []users.BackendScope{
			{Path: "/nas-gemeinsam", Scope: "/band", Permissions: users.SourceFilePermissions{View: true, Download: true}},
		},
	}
	target := &users.User{
		FrontendUser: users.FrontendUser{
			Username: "new-account",
			Password: "some-password",
			FrontendScopes: []users.FrontendScope{{
				Name: "Gemeinsam", Scope: "/band/chor",
				Permissions: &users.SourceFilePermissions{View: true, Download: true},
			}},
		},
	}
	if err := validateManagerCreate(manager, target); err != nil {
		t.Fatalf("valid manager-created account rejected: %v", err)
	}
	if target.LoginMethod != users.LoginMethodPassword || !target.RequirePasswordChange {
		t.Fatalf("expected password login and forced first-login password change, got login=%q requireChange=%v", target.LoginMethod, target.RequirePasswordChange)
	}
	if target.LockPassword || target.DisableSettings || target.DisableUpdateNotifications || target.ShowAdvancedProfile || target.OtpEnabled {
		t.Fatal("manager-created account retained a restricted account-control setting")
	}
}

func TestValidateManagerPatchCannotDisableRequiredPasswordChange(t *testing.T) {
	manager := &users.User{FrontendUser: users.FrontendUser{Username: "tom", UserManager: true}}
	target := &users.User{FrontendUser: users.FrontendUser{Username: "managed", ManagedBy: "tom"}}
	req := &UserRequest{
		Which: []string{"requirePasswordChange"},
		User:  users.User{FrontendUser: users.FrontendUser{RequirePasswordChange: false}},
	}
	if err := validateManagerPatch(manager, target, req); err == nil {
		t.Fatal("user managers must not disable a required password change")
	}
	req.User.RequirePasswordChange = true
	if err := validateManagerPatch(manager, target, req); err != nil {
		t.Fatalf("user managers should be able to require a password change: %v", err)
	}
}

func TestValidateUserManagerScopesRejectsDuplicateSources(t *testing.T) {
	setUserManagerTestSources(t)
	perms := &users.SourceFilePermissions{View: true, Download: true}
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username:       "tom",
			UserManager:    true,
			ManagedSources: []string{"Gemeinsam"},
		},
		BackendScopes: []users.BackendScope{
			{Path: "/nas-gemeinsam", Scope: "/band", Permissions: users.SourceFilePermissions{View: true, Download: true}},
			{Path: "/nas-gemeinsam", Scope: "/", Permissions: users.SourceFilePermissions{View: true, Download: true, Modify: true}},
		},
	}
	if err := validateUserManagerScopes(manager, []users.FrontendScope{{
		Name: "Gemeinsam", Scope: "/band/chor", Permissions: perms,
	}}); err == nil {
		t.Fatal("manager with ambiguous duplicate source scopes must not delegate access")
	}

	manager.BackendScopes = manager.BackendScopes[:1]
	requested := []users.FrontendScope{
		{Name: "Gemeinsam", Scope: "/band/chor", Permissions: perms},
		{Name: "Gemeinsam", Scope: "/band/other", Permissions: perms},
	}
	if err := validateUserManagerScopes(manager, requested); err == nil {
		t.Fatal("a managed account must not receive duplicate scopes for one source")
	}
}


func TestValidateManagerPatchRejectsPrivilegedAndBackendFields(t *testing.T) {
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", UserManager: true,
			Permissions: users.Permissions{Share: true},
		},
	}
	target := &users.User{
		FrontendUser: users.FrontendUser{Username: "managed", ManagedBy: "tom"},
	}
	for _, field := range []string{
		"admin", "userManager", "managedBy", "managedSources",
		"loginMethod", "otpEnabled", "passkeyCredentials", "pinnedItems",
		"apiKeys", "tokens", "totpSecret", "totpNonce",
		"effectiveToolAccess", "toolAccess", "sidebarLinks", "groups",
		"lockPassword", "disableSettings", "showAdvancedProfile",
	} {
		t.Run("rejects_"+field, func(t *testing.T) {
			req := &UserRequest{Which: []string{field}}
			if err := validateManagerPatch(manager, target, req); err == nil {
				t.Fatalf("expected manager patch field %q to be rejected", field)
			}
		})
	}
}

func TestValidateManagerPatchAllowsOnlyDelegatedScopeAndShareChanges(t *testing.T) {
	setUserManagerTestSources(t)
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", UserManager: true,
			ManagedSources: []string{"Gemeinsam"},
			Permissions: users.Permissions{Share: true},
		},
		BackendScopes: []users.BackendScope{{
			Path: "/nas-gemeinsam", Scope: "/band",
			Permissions: users.SourceFilePermissions{View: true, Download: true},
		}},
	}
	target := &users.User{FrontendUser: users.FrontendUser{Username: "managed", ManagedBy: "tom"}}
	perms := users.MarkSourceFilePermissionsConfigured(users.SourceFilePermissions{View: true})
	scopeReq := &UserRequest{
		Which: []string{"scopes"},
		User: users.User{FrontendUser: users.FrontendUser{FrontendScopes: []users.FrontendScope{{
			Name: "Gemeinsam", Scope: "/band/chor", Permissions: &perms,
		}}}},
	}
	if err := validateManagerPatch(manager, target, scopeReq); err != nil {
		t.Fatalf("narrower delegated scope should be allowed: %v", err)
	}
	shareReq := &UserRequest{
		Which: []string{"permissions"},
		User: users.User{FrontendUser: users.FrontendUser{Permissions: users.Permissions{Share: true}}},
	}
	if err := validateManagerPatch(manager, target, shareReq); err != nil {
		t.Fatalf("share permission within manager's own grant should be allowed: %v", err)
	}
}
