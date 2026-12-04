package settings_test

import (
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

func TestMergeDefaultEnabledBackendScopes_RespectsDeclinedSources(t *testing.T) {
	settings.Config.Server.Sources = []*settings.Source{
		{Path: "/pathA", Name: "a", Config: settings.SourceConfig{DefaultEnabled: true, DefaultUserScope: "/a"}},
		{Path: "/pathB", Name: "b", Config: settings.SourceConfig{DefaultEnabled: true, DefaultUserScope: "/b"}},
	}
	t.Cleanup(func() { settings.Config.Server.Sources = nil })

	existing := []users.BackendScope{{Path: "/pathA", Scope: "/a"}}
	got := settings.MergeDefaultEnabledBackendScopes(existing, []string{"/pathB"})
	if len(got) != 1 || got[0].Path != "/pathA" {
		t.Fatalf("declined source re-added: %#v", got)
	}
}

func TestComputeDeclinedDefaultSources(t *testing.T) {
	settings.Config.Server.Sources = []*settings.Source{
		{Path: "/pathA", Name: "a", Config: settings.SourceConfig{DefaultEnabled: true}},
		{Path: "/pathB", Name: "b", Config: settings.SourceConfig{DefaultEnabled: true}},
	}
	t.Cleanup(func() { settings.Config.Server.Sources = nil })

	declined := settings.ComputeDeclinedDefaultSources([]users.BackendScope{{Path: "/pathA", Scope: "/"}})
	if len(declined) != 1 || declined[0] != "/pathB" {
		t.Fatalf("ComputeDeclinedDefaultSources() = %#v", declined)
	}
}

func TestApplyUserDefaultsKeepsExplicitlyDeclinedDefaultSources(t *testing.T) {
	saved := settings.Config
	defer func() { settings.Config = saved }()

	settings.Config = settings.Settings{
		Server: settings.Server{
			Sources: []*settings.Source{
				{Path: "/pathA", Name: "a", Config: settings.SourceConfig{DefaultEnabled: true, DefaultUserScope: "/a"}},
				{Path: "/pathB", Name: "b", Config: settings.SourceConfig{DefaultEnabled: true, DefaultUserScope: "/b"}},
			},
		},
	}
	u := &users.User{
		FrontendUser: users.FrontendUser{Username: "managed-user"},
		BackendScopes: []users.BackendScope{
			{Path: "/pathA", Scope: "/a", Permissions: users.SourceFilePermissions{View: true, Download: true}},
		},
		DeclinedDefaultSources: []string{"/pathB"},
	}

	settings.ApplyUserDefaultsFromKeepingAccountPermissions(u, settings.UserDefaults{})

	if len(u.BackendScopes) != 1 || u.BackendScopes[0].Path != "/pathA" {
		t.Fatalf("explicitly declined default source was re-added: %#v", u.BackendScopes)
	}
}


func TestApplyUserDefaultsDoesNotAddDefaultSourcesToManagerOwnedAccounts(t *testing.T) {
	saved := settings.Config
	defer func() { settings.Config = saved }()
	settings.Config = settings.Settings{
		Server: settings.Server{
			Sources: []*settings.Source{
				{Path: "/allowed", Name: "Allowed", Config: settings.SourceConfig{DefaultEnabled: true, DefaultUserScope: "/band"}},
				{Path: "/outside", Name: "Outside", Config: settings.SourceConfig{DefaultEnabled: true, DefaultUserScope: "/"}},
			},
		},
	}
	u := &users.User{
		FrontendUser: users.FrontendUser{Username: "managed-user", ManagedBy: "tom"},
		BackendScopes: []users.BackendScope{
			{Path: "/allowed", Scope: "/band/chor", Permissions: users.SourceFilePermissions{View: true}},
		},
	}

	settings.ApplyUserDefaultsFromKeepingAccountPermissions(u, settings.UserDefaults{})

	if len(u.BackendScopes) != 1 || u.BackendScopes[0].Path != "/allowed" || u.BackendScopes[0].Scope != "/band/chor" {
		t.Fatalf("manager-owned account inherited or changed a source scope: %#v", u.BackendScopes)
	}
}
