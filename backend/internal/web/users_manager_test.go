package web

import (
	"encoding/json"
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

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
			Username:    "tom",
			UserManager: true,
		},
	}
	dirkMueller := &users.User{
		ID: 22,
		FrontendUser: users.FrontendUser{
			Username: "dirk.mueller",
		},
	}
	if !userManagerCanAccessTarget(manager, dirkMueller) || !isTomDirkException(manager, dirkMueller) {
		t.Fatal("Tom should have the explicit exception for dirk.mueller")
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
	assignedElsewhere := &users.User{FrontendUser: users.FrontendUser{Username: "dirk.mueller", ManagedBy: "another-manager"}}
	if userManagerCanAccessTarget(manager, assignedElsewhere) {
		t.Fatal("the exception must not bypass another manager's ownership")
	}
	otherManager := &users.User{FrontendUser: users.FrontendUser{Username: "other-manager", UserManager: true}}
	if userManagerCanAccessTarget(otherManager, dirkMueller) {
		t.Fatal("the exception must be limited to Tom")
	}
}

func TestValidateManagerPatchAllowsScopedDirkMuellerAccessButLocksGlobalPermissions(t *testing.T) {
	setupTestEnv(t)
	setUserManagerTestSources(t)
	all := users.SourceFilePermissions{View: true, Download: true, Modify: true, Create: true, Delete: true}
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", UserManager: true,
			ManagedSources: []string{"Gemeinsam"},
		},
		BackendScopes: []users.BackendScope{
			{Path: "/nas-tom", Scope: "/", Permissions: all},
			{Path: "/nas-gemeinsam", Scope: "/band", Permissions: all},
			{Path: "/nas-firma-tom", Scope: "/", Permissions: all},
		},
	}
	target := &users.User{FrontendUser: users.FrontendUser{Username: "dirk.mueller"}}
	permissions := &users.SourceFilePermissions{View: true, Download: true, Modify: true, Create: true, Delete: true}
	validScopes := []users.FrontendScope{
		{Name: "Tom", Scope: "/team", Permissions: permissions},
		{Name: "Gemeinsam", Scope: "/band/chor", Permissions: permissions},
		{Name: "Firma (Tom)", Scope: "/firma", Permissions: permissions},
	}
	validPatch := &UserRequest{
		Which: []string{"scopes"},
		User: users.User{FrontendUser: users.FrontendUser{FrontendScopes: validScopes}},
	}
	if err := validateManagerPatch(manager, target, validPatch); err != nil {
		t.Fatalf("the three explicitly approved sources and full delegated file rights should be accepted: %v", err)
	}

	for _, forbidden := range []string{"Dirk", "folder"} {
		t.Run("rejects_source_"+forbidden, func(t *testing.T) {
			scopes := append([]users.FrontendScope(nil), validScopes...)
			scopes = append(scopes, users.FrontendScope{Name: forbidden, Scope: "/", Permissions: permissions})
			req := &UserRequest{
				Which: []string{"scopes"},
				User: users.User{FrontendUser: users.FrontendUser{FrontendScopes: scopes}},
			}
			if err := validateManagerPatch(manager, target, req); err == nil {
				t.Fatalf("source %q must not be assignable through the exception", forbidden)
			}
		})
	}

	lockedGlobal := &UserRequest{
		Which: []string{"permissions"},
		User: users.User{
			FrontendUser: users.FrontendUser{Permissions: users.Permissions{Admin: true}},
			PermissionsFieldMask: users.GlobalPermissionsFieldMask{Admin: true},
		},
	}
	if err := validateManagerPatch(manager, target, lockedGlobal); err == nil {
		t.Fatal("administrator privilege must remain locked for the exception")
	}
	lockedShare := &UserRequest{
		Which: []string{"permissions"},
		User: users.User{
			FrontendUser: users.FrontendUser{Permissions: users.Permissions{Share: true}},
			PermissionsFieldMask: users.GlobalPermissionsFieldMask{Share: true},
		},
	}
	if err := validateManagerPatch(manager, target, lockedShare); err == nil {
		t.Fatal("share privilege cannot be granted when Tom does not already have it")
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
func TestValidateTomDirkExceptionScopesRejectsMismappedTomSource(t *testing.T) {
	setUserManagerTestSources(t)
	original := users.GetSourceConfig()
	wrongTom := users.SourceInfo{Path: "/nas-dirk", Name: "Tom", DefaultUserScope: "/"}
	users.SetSourceConfig(&users.SourceConfigProvider{
		GetSourceByPath: func(path string) (users.SourceInfo, bool) {
			if path == "/nas-dirk" {
				return wrongTom, true
			}
			return original.GetSourceByPath(path)
		},
		GetSourceByName: func(name string) (users.SourceInfo, bool) {
			if name == "Tom" {
				return wrongTom, true
			}
			return original.GetSourceByName(name)
		},
		GetAllSources: original.GetAllSources,
	})
	t.Cleanup(func() { users.SetSourceConfig(original) })

	manager := &users.User{
		FrontendUser: users.FrontendUser{Username: "tom", UserManager: true},
		BackendScopes: []users.BackendScope{
			{Path: "/nas-dirk", Scope: "/", Permissions: users.SourceFilePermissions{View: true}},
		},
	}
	requested := []users.FrontendScope{{
		Name: "Tom", Scope: "/", Permissions: &users.SourceFilePermissions{View: true},
	}}
	if err := validateTomDirkExceptionScopes(manager, requested); err == nil {
		t.Fatal("a display name mapped to the Dirk source path must be rejected")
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
		"/nas-tom":       {Path: "/nas-tom", Name: "Tom", DefaultUserScope: "/"},
		"/nas-gemeinsam": {Path: "/nas-gemeinsam", Name: "Gemeinsam", DefaultUserScope: "/"},
		"/nas-firma-tom": {Path: "/nas-firma-tom", Name: "Firma (Tom)", DefaultUserScope: "/"},
		"/nas-dirk":      {Path: "/nas-dirk", Name: "Dirk", DefaultUserScope: "/"},
		"/folder":        {Path: "/folder", Name: "folder", DefaultUserScope: "/"},
	}
	byName := map[string]users.SourceInfo{}
	previousMap := settings.Config.Server.SourceMap
	testMap := make(map[string]*settings.Source, len(previousMap)+len(sources))
	for key, value := range previousMap {
		testMap[key] = value
	}
	for _, source := range sources {
		byName[source.Name] = source
		testMap[source.Path] = &settings.Source{Path: source.Path, Name: source.Name}
	}
	settings.Config.Server.SourceMap = testMap
	t.Cleanup(func() { settings.Config.Server.SourceMap = previousMap })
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
			return []users.SourceInfo{
				sources["/nas-tom"], sources["/nas-gemeinsam"], sources["/nas-firma-tom"],
				sources["/nas-dirk"], sources["/folder"],
			}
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


// These table-driven tests exercise boundary and malformed-input cases that are
// easy to miss in a UI-only review. They intentionally test the authorization
// helpers directly, independent of frontend visibility.
func TestScopePathWithinAdversarialBoundaries(t *testing.T) {
	tests := []struct {
		name, parent, child string
		want bool
	}{
		{"empty parent is root", "", "/private", true},
		{"same path", "/band", "/band", true},
		{"sibling rejected", "/band", "/chor", false},
		{"prefix sibling rejected", "/band", "/band-old", false},
		{"root contains child", "/", "/band", true},
		{"empty child is root", "/band", "", false},
		{"dot segment is normalized", "/band", "/band/./chor", true},
		{"duplicate separators are normalized", "/band", "/band//chor", true},
		{"trailing separator is harmless", "/band/", "/band/chor/", true},
		{"case remains distinct", "/Band", "/band/chor", false},
		{"unicode child", "/band", "/band/öcher", true},
		{"encoded traversal is not decoded", "/band", "/band/%2e%2e/private", true},
		{"encoded slash remains a segment", "/band", "/band%2fprivate", false},
		{"parent traversal at start", "/band", "../private", false},
		{"parent traversal in middle", "/band", "/band/x/../private", false},
		{"parent traversal at end", "/band", "/band/..", false},
		{"backslash in parent", "/band\\private", "/band/private", false},
		{"NUL in parent", "/band\x00private", "/band/private", false},
		{"NUL in child", "/band", "/band/\x00private", false},
		{"deep descendant", "/band", "/band/chor/2026", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := scopePathWithin(tt.parent, tt.child); got != tt.want {
				t.Fatalf("scopePathWithin(%q, %q) = %v, want %v", tt.parent, tt.child, got, tt.want)
			}
		})
	}
}

func TestValidateManagerCreateRejectsMissingAuthorityAndUnsafeState(t *testing.T) {
	setUserManagerTestSources(t)
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", UserManager: true, ManagedSources: []string{"Gemeinsam"},
		},
		BackendScopes: []users.BackendScope{{
			Path: "/nas-gemeinsam", Scope: "/band",
			Permissions: users.SourceFilePermissions{View: true, Download: true},
		}},
	}
	valid := func() *users.User {
		return &users.User{FrontendUser: users.FrontendUser{
			Username: "new-user", Password: "initial",
			FrontendScopes: []users.FrontendScope{{
				Name: "Gemeinsam", Scope: "/band/chor",
				Permissions: &users.SourceFilePermissions{View: true},
			}},
		}}
	}
	tests := []struct {
		name string
		actor *users.User
		target func() *users.User
	}{
		{"nil actor", nil, valid},
		{"nil target", manager, func() *users.User { return nil }},
		{"ordinary user", &users.User{FrontendUser: users.FrontendUser{Username: "member"}}, valid},
		{"manager role escalation", manager, func() *users.User { u := valid(); u.UserManager = true; return u }},
		{"preassigned owner", manager, func() *users.User { u := valid(); u.ManagedBy = "someone-else"; return u }},
		{"preassigned managed sources", manager, func() *users.User { u := valid(); u.ManagedSources = []string{"Gemeinsam"}; return u }},
		{"empty password", manager, func() *users.User { u := valid(); u.Password = "  "; return u }},
		{"external login", manager, func() *users.User { u := valid(); u.LoginMethod = users.LoginMethodOidc; return u }},
		{"admin permission", manager, func() *users.User { u := valid(); u.Permissions.Admin = true; return u }},
		{"API permission", manager, func() *users.User { u := valid(); u.Permissions.Api = true; return u }},
		{"realtime permission", manager, func() *users.User { u := valid(); u.Permissions.Realtime = true; return u }},
		{"global modify permission", manager, func() *users.User { u := valid(); u.Permissions.Modify = true; return u }},
		{"source omitted", manager, func() *users.User { u := valid(); u.FrontendScopes = nil; return u }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var target *users.User
			if tt.target != nil { target = tt.target() }
			if err := validateManagerCreate(tt.actor, target); err == nil {
				t.Fatal("expected unsafe manager-created account to be rejected")
			}
		})
	}
}

func TestValidateUserManagerScopesRejectsEveryExcessPermission(t *testing.T) {
	setUserManagerTestSources(t)
	manager := &users.User{
		FrontendUser: users.FrontendUser{Username: "tom", UserManager: true, ManagedSources: []string{"Gemeinsam"}},
		BackendScopes: []users.BackendScope{{
			Path: "/nas-gemeinsam", Scope: "/band",
			Permissions: users.SourceFilePermissions{View: true, Download: true},
		}},
	}
	tests := []struct {
		name string
		perms users.SourceFilePermissions
	}{
		{"modify", users.SourceFilePermissions{View: true, Modify: true}},
		{"create", users.SourceFilePermissions{View: true, Create: true}},
		{"delete", users.SourceFilePermissions{View: true, Delete: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scope := users.FrontendScope{Name: "Gemeinsam", Scope: "/band/chor", Permissions: &tt.perms}
			if err := validateUserManagerScopes(manager, []users.FrontendScope{scope}); err == nil {
				t.Fatalf("manager must not delegate %q beyond their own permissions", tt.name)
			}
		})
	}
}

func TestValidateUserManagerScopesRejectsMalformedRequests(t *testing.T) {
	setUserManagerTestSources(t)
	manager := &users.User{
		FrontendUser: users.FrontendUser{Username: "tom", UserManager: true, ManagedSources: []string{"Gemeinsam"}},
		BackendScopes: []users.BackendScope{{
			Path: "/nas-gemeinsam", Scope: "/band",
			Permissions: users.SourceFilePermissions{View: true, Download: true},
		}},
	}
	perms := &users.SourceFilePermissions{View: true}
	tests := []struct {
		name string
		scopes []users.FrontendScope
	}{
		{"nil permissions", []users.FrontendScope{{Name: "Gemeinsam", Scope: "/band", Permissions: nil}}},
		{"backslash", []users.FrontendScope{{Name: "Gemeinsam", Scope: "/band\\private", Permissions: perms}}},
		{"NUL", []users.FrontendScope{{Name: "Gemeinsam", Scope: "/band/\x00private", Permissions: perms}}},
		{"parent segment", []users.FrontendScope{{Name: "Gemeinsam", Scope: "/band/../private", Permissions: perms}}},
		{"unknown source", []users.FrontendScope{{Name: "unknown", Scope: "/", Permissions: perms}}},
		{"duplicate source", []users.FrontendScope{
			{Name: "Gemeinsam", Scope: "/band/a", Permissions: perms},
			{Name: "Gemeinsam", Scope: "/band/b", Permissions: perms},
		}},
		{"zero sources", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateUserManagerScopes(manager, tt.scopes); err == nil {
				t.Fatal("expected malformed or ambiguous scope request to be rejected")
			}
		})
	}
}


func TestUserManagerTargetAuthorizationMatrix(t *testing.T) {
	manager := &users.User{ID: 10, FrontendUser: users.FrontendUser{
		Username: "tom", UserManager: true,
	}}
	tests := []struct {
		name string
		actor *users.User
		target *users.User
		owns, accesses bool
	}{
		{"owned ordinary account", manager, &users.User{ID: 11, FrontendUser: users.FrontendUser{Username: "band", ManagedBy: "tom"}}, true, true},
		{"self", manager, &users.User{ID: 10, FrontendUser: users.FrontendUser{Username: "tom", ManagedBy: "tom"}}, false, false},
		{"wrong owner", manager, &users.User{ID: 11, FrontendUser: users.FrontendUser{Username: "band", ManagedBy: "other"}}, false, false},
		{"unassigned", manager, &users.User{ID: 11, FrontendUser: users.FrontendUser{Username: "band"}}, false, false},
		{"administrator target", manager, &users.User{ID: 11, FrontendUser: users.FrontendUser{Username: "admin", ManagedBy: "tom", Permissions: users.Permissions{Admin: true}}}, false, false},
		{"manager target", manager, &users.User{ID: 11, FrontendUser: users.FrontendUser{Username: "other-manager", ManagedBy: "tom", UserManager: true}}, false, false},
		{"nil actor", nil, &users.User{ID: 11, FrontendUser: users.FrontendUser{Username: "band", ManagedBy: "tom"}}, false, false},
		{"nil target", manager, nil, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := userManagerOwnsTarget(tt.actor, tt.target); got != tt.owns {
				t.Fatalf("userManagerOwnsTarget()=%v, want %v", got, tt.owns)
			}
			if got := userManagerCanAccessTarget(tt.actor, tt.target); got != tt.accesses {
				t.Fatalf("userManagerCanAccessTarget()=%v, want %v", got, tt.accesses)
			}
		})
	}
}
