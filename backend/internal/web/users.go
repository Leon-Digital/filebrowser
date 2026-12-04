package web

import (
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"sort"
	"strings"

	"github.com/gtsteffaniak/filebrowser/backend/internal/activity"
	"github.com/gtsteffaniak/filebrowser/backend/internal/adapters/fs/files"

	activitydb "github.com/gtsteffaniak/filebrowser/backend/internal/database/activity"
	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/errors"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/internal/toolaccess"
	"github.com/gtsteffaniak/filebrowser/backend/internal/usersidebar"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
	"github.com/gtsteffaniak/go-logger/logger"
)

type UserRequest struct {
	Which []string   `json:"which"`
	User  users.User `json:"data"`
}

// canManageUsers is intentionally separate from global administrator permission.
func canManageUsers(actor *users.User) bool {
	return actor != nil && (actor.Permissions.Admin || actor.UserManager)
}

func userManagerOwnsTarget(actor, target *users.User) bool {
	return actor != nil && target != nil && actor.UserManager &&
		target.ID != actor.ID && !target.Permissions.Admin && !target.UserManager &&
		target.ManagedBy == actor.Username
}

// isTomDirkException identifies the one account Tom may manage outside his
// ordinary ManagedBy assignments. The account remains unowned by Tom.
func isTomDirkException(actor, target *users.User) bool {
	return actor != nil && target != nil && actor.UserManager &&
		actor.Username == "tom" && target.Username == "dirk.mueller" &&
		target.ManagedBy == "" && !target.Permissions.Admin && !target.UserManager
}

func userManagerCanAccessTarget(actor, target *users.User) bool {
	return userManagerOwnsTarget(actor, target) || isTomDirkException(actor, target)
}

func tomDirkExceptionSourceAllowlist() []string {
	return []string{"Tom", "Gemeinsam", "Firma (Tom)"}
}

// validateManagerCreatePayload rejects backend-only and secret-bearing fields
// before decoding into users.User. These fields are not safe to accept from a
// limited manager even if later code happens to ignore them.
func validateManagerCreatePayload(body []byte) error {
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return err
	}
	if len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return fmt.Errorf("user data is required")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(envelope.Data, &fields); err != nil {
		return err
	}
	normalizedFields := make(map[string]json.RawMessage, len(fields))
	for key, value := range fields {
		normalizedFields[strings.ToLower(key)] = value
	}
	blocked := map[string]bool{
		"id": true, "version": true, "perm": true,
		"backendscopes": true, "backendsourcepermissions": true, "sourcepermissions": true,
		"tokens": true, "apikeys": true, "totpsecret": true, "totpnonce": true,
		"passkeycredentials": true, "pinneditems": true,
		"declineddefaultsources": true, "effectivetoolaccess": true,
		"lockpassword": true, "disablesettings": true,
		"disableupdatenotifications": true, "showadvancedprofile": true,
		"usermanager": true, "managedby": true, "managedsources": true,
	}
	for key := range normalizedFields {
		if blocked[key] {
			return fmt.Errorf("user managers cannot submit protected field %q", key)
		}
	}
	if raw, ok := normalizedFields["otpenabled"]; ok {
		var enabled bool
		if err := json.Unmarshal(raw, &enabled); err != nil {
			return fmt.Errorf("invalid otpEnabled value")
		}
		if enabled {
			return fmt.Errorf("user managers cannot configure OTP")
		}
	}
	if raw, ok := normalizedFields["loginmethod"]; ok {
		var method string
		if err := json.Unmarshal(raw, &method); err != nil {
			return fmt.Errorf("invalid loginMethod value")
		}
		if method != "" && method != string(users.LoginMethodPassword) {
			return fmt.Errorf("user managers may create password-login accounts only")
		}
	}
	return nil
}

func scopePathWithin(parent, child string) bool {
	clean := func(value string) (string, bool) {
		if strings.ContainsRune(value, '\\') || strings.ContainsRune(value, 0) {
			return "", false
		}
		for _, part := range strings.Split(value, "/") {
			if part == ".." {
				return "", false
			}
		}
		if value == "" {
			value = "/"
		}
		return path.Clean("/" + strings.TrimPrefix(value, "/")), true
	}
	p, ok := clean(parent)
	if !ok {
		return false
	}
	c, ok := clean(child)
	if !ok {
		return false
	}
	return p == "/" || c == p || strings.HasPrefix(c, p+"/")
}

// validateUserManagerScopes restricts a manager to explicitly delegated sources and
// to the same or narrower paths and file permissions the manager already has.
func validateUserManagerScopes(manager *users.User, requested []users.FrontendScope) error {
	if manager == nil || len(requested) == 0 {
		return fmt.Errorf("at least one explicitly assigned source scope is required")
	}
	// Validate the raw API path before APIScopesToBackend normalizes it. This
	// rejects traversal syntax even when normalization would land back inside
	// the delegated directory.
	for _, scope := range requested {
		if scope.Permissions == nil {
			return fmt.Errorf("explicit per-source permissions are required")
		}
		if strings.ContainsRune(scope.Scope, '\\') || strings.ContainsRune(scope.Scope, 0) {
			return fmt.Errorf("requested scope contains an invalid path character")
		}
		for _, part := range strings.Split(scope.Scope, "/") {
			if part == ".." {
				return fmt.Errorf("requested scope must not contain parent traversal")
			}
		}
	}
	backend, err := users.APIScopesToBackend(requested)
	if err != nil {
		return err
	}
	if len(backend) != len(requested) {
		return fmt.Errorf("one or more requested sources could not be resolved")
	}
	allowed := make(map[string]users.BackendScope, len(manager.ManagedSources))
	for _, sourceName := range manager.ManagedSources {
		source, ok := users.ResolveSourceKey(sourceName)
		if !ok {
			continue
		}
		var ownScope *users.BackendScope
		for i := range manager.BackendScopes {
			if manager.BackendScopes[i].Path != source.Path {
				continue
			}
			if ownScope != nil {
				return fmt.Errorf("manager has ambiguous duplicate scopes for source %q", source.Name)
			}
			ownScope = &manager.BackendScopes[i]
		}
		if ownScope != nil {
			allowed[source.Path] = *ownScope
		}
	}
	seenRequestedSources := make(map[string]bool, len(backend))
	for i, requestedScope := range backend {
		if seenRequestedSources[requestedScope.Path] {
			return fmt.Errorf("a source may only be assigned once")
		}
		seenRequestedSources[requestedScope.Path] = true
		frontendScope := requested[i]
		source, sourceOK := users.ResolveSourceKey(frontendScope.Name)
		if !sourceOK {
			return fmt.Errorf("requested source does not exist")
		}
		if requestedScope.Path == "/folder" || source.Path == "/folder" ||
			strings.EqualFold(source.Name, "folder") || strings.EqualFold(frontendScope.Name, "folder") {
			return fmt.Errorf("the test source /folder is not available to user managers")
		}
		if requestedScope.Quota != nil {
			return fmt.Errorf("user managers cannot assign or change quotas")
		}
		ownScope, ok := allowed[requestedScope.Path]
		if !ok {
			return fmt.Errorf("source is outside the manager's delegated source list")
		}
		if !scopePathWithin(ownScope.Scope, requestedScope.Scope) {
			return fmt.Errorf("requested scope is outside the manager's own scope")
		}
		if err := state.ValidateDelegatedPathAccess(requestedScope.Path, requestedScope.Scope, manager.Username); err != nil {
			return err
		}
		if (requestedScope.Permissions.View && !ownScope.Permissions.View) ||
			(requestedScope.Permissions.Download && !ownScope.Permissions.Download) ||
			(requestedScope.Permissions.Modify && !ownScope.Permissions.Modify) ||
			(requestedScope.Per