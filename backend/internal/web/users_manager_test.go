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
		{"same root", "/", "/"},
		{"root contains child", "/", "/band"},
		{"parent contains child", "/band", "/band/chor"},
		{"same path", "/band", "/band"},
		{"sibling rejected", "/band", "/chor"},
		{"prefix sibling rejected", "/band", "/band-old"},
		{"traversal rejected", "/band", "/band/../private"},
		{"backslash rejected", "/band", "/band\\private"},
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
		"passkeyCredentials", "pinnedItems", "userManager", "managedBy", "managedSources",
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
	if err := validateManagerPatch(manager, target, &UserRequest{Which: []string{"password"}}); err != nil {
		t.Fatalf("password reset should be allowed for the exception account: %v", err)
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
	} {
		if err := validateManagerGlobalPermissions(manager, p); err == nil {
			t.Fatalf("expected privileged permissions %+v to be rejected", p)
		}
	}
	if err := validateManagerGlobalPermissions(manager, users.Permissions{}); err != nil {
		t.Fatalf("deny-all global permissions should be allowed: %v", err)
	}
}
