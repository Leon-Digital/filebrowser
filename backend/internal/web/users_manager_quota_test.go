package web

import (
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
)

func TestManagerScopePatchProtectsExistingQuota(t *testing.T) {
	setUserManagerTestSources(t)
	manager := &users.User{
		FrontendUser: users.FrontendUser{
			Username: "tom", UserManager: true,
			ManagedSources: []string{"Gemeinsam"},
		},
		BackendScopes: []users.BackendScope{{
			Path: "/nas-gemeinsam", Scope: "/band",
			Permissions: users.SourceFilePermissions{View: true, Download: true},
		}},
	}
	stored := users.ScopeQuota{ID: "quota-test", LimitBytes: 1024, Meter: "index_scope"}
	target := &users.User{
		FrontendUser: users.FrontendUser{Username: "managed", ManagedBy: "tom"},
		BackendScopes: []users.BackendScope{{
			Path: "/nas-gemeinsam", Scope: "/band/chor", Quota: &stored,
		}},
	}
	changed := stored
	changed.LimitBytes *= 2
	perms := &users.SourceFilePermissions{View: true}
	for _, tc := range []struct {
		name, scope string
		quota       *users.ScopeQuota
		want        bool
	}{
		{"omitted quota", "/band/chor", nil, true},
		{"unchanged quota", "/band/chor", &stored, true},
		{"changed quota", "/band/chor", &changed, false},
		{"relocated quota", "/band/other", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &UserRequest{
				Which: []string{"scopes"},
				User: users.User{FrontendUser: users.FrontendUser{
					FrontendScopes: []users.FrontendScope{{
						Name: "Gemeinsam", Scope: tc.scope, Permissions: perms, Quota: tc.quota,
					}},
				}},
			}
			err := validateManagerPatch(manager, target, req)
			if (err == nil) != tc.want {
				t.Fatalf("validation error=%v; want allowed=%t", err, tc.want)
			}
			if !tc.want {
				return
			}
			backend, err := users.APIScopesToBackend(req.User.FrontendScopes)
			if err != nil {
				t.Fatal(err)
			}
			if err := state.PreserveManagedScopeQuotas(target.BackendScopes, backend); err != nil {
				t.Fatal(err)
			}
			if len(backend) != 1 || backend[0].Quota == nil || *backend[0].Quota != stored {
				t.Fatalf("stored quota not preserved: %#v", backend)
			}
		})
	}
}

func TestManagerScopeQuotaGuardRejectsCreationAndRemoval(t *testing.T) {
	setUserManagerTestSources(t)
	limit := &users.ScopeQuota{ID: "quota-test", LimitBytes: 1024, Meter: "index_scope"}
	scopes := []users.BackendScope{{Path: "/nas-gemeinsam", Scope: "/band", Quota: limit}}
	if err := state.PreserveManagedScopeQuotas(nil, scopes); err == nil {
		t.Fatal("new quota accepted")
	}
	if err := state.PreserveManagedScopeQuotas(scopes, nil); err == nil {
		t.Fatal("existing quota removal accepted")
	}
}
