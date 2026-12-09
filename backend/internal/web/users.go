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
			(requestedScope.Permissions.Create && !ownScope.Permissions.Create) ||
			(requestedScope.Permissions.Delete && !ownScope.Permissions.Delete) {
			return fmt.Errorf("requested file permissions exceed the manager's own permissions")
		}
	}
	return nil
}

// validateTomDirkExceptionScopes gives the explicit exception a fixed source
// allowlist and fixed canonical source paths. It still retains the manager's
// own path and per-source permission ceilings.
func validateTomDirkExceptionScopes(actor *users.User, requested []users.FrontendScope) error {
	if actor == nil || !actor.UserManager || actor.Username != "tom" {
		return fmt.Errorf("the Tom-to-Dirk exception is not authorized")
	}
	expectedPaths := map[string]string{
		"Tom":         "/nas-tom",
		"Gemeinsam":   "/nas-gemeinsam",
		"Firma (Tom)": "/nas-firma-tom",
	}
	for _, scope := range requested {
		expectedPath, allowed := expectedPaths[scope.Name]
		if !allowed {
			return fmt.Errorf("source %q is not allowed for the Tom-to-Dirk exception", scope.Name)
		}
		source, ok := users.ResolveSourceKey(scope.Name)
		if !ok || source.Path != expectedPath {
			return fmt.Errorf("approved source %q must resolve to %q", scope.Name, expectedPath)
		}
	}
	delegated := *actor
	delegated.ManagedSources = tomDirkExceptionSourceAllowlist()
	return validateUserManagerScopes(&delegated, requested)
}

func markManagerScopePermissionsConfigured(scopes []users.FrontendScope) {
	for i := range scopes {
		if scopes[i].Permissions == nil {
			continue
		}
		perms := users.MarkSourceFilePermissionsConfigured(*scopes[i].Permissions)
		scopes[i].Permissions = &perms
	}
}

func validateManagerGlobalPermissions(actor *users.User, requested users.Permissions) error {
	if requested.Admin || requested.Api || requested.Realtime {
		return fmt.Errorf("user managers cannot grant administrator, API, or realtime privileges")
	}
	if requested.HasAnyFilePermission() {
		return fmt.Errorf("user managers cannot use deprecated global file permissions; use per-source scopes")
	}
	if requested.Share && !actor.Permissions.Share {
		return fmt.Errorf("user manager cannot grant share permission they do not have")
	}
	return nil
}

// validateManagerUpdatePermissions keeps global account privileges outside a
// manager's authority. PATCH replaces the complete Permissions struct, so
// omitted keys must be restored from the stored target rather than becoming
// false by JSON zero-value decoding.
func validateManagerUpdatePermissions(actor, target *users.User, requested *users.User) error {
	if actor == nil || target == nil || requested == nil {
		return fmt.Errorf("user-manager permission validation requires actor, target, and request")
	}
	mask := requested.EffectiveGlobalPermissionsMask()
	permissions := &requested.Permissions

	if mask.Admin && permissions.Admin != target.Permissions.Admin {
		return fmt.Errorf("user managers cannot change global administrator privileges")
	}
	if mask.Api && permissions.Api != target.Permissions.Api {
		return fmt.Errorf("user managers cannot change global API privileges")
	}
	if mask.Realtime && permissions.Realtime != target.Permissions.Realtime {
		return fmt.Errorf("user managers cannot change global realtime privileges")
	}
	if permissions.HasAnyFilePermission() {
		return fmt.Errorf("user managers cannot use deprecated global file permissions; use per-source scopes")
	}
	if mask.Share && permissions.Share && !target.Permissions.Share && !actor.Permissions.Share {
		return fmt.Errorf("user manager cannot grant share permission they do not have")
	}

	// A permissions PATCH replaces the struct as a whole. Preserve every
	// global privilege that the manager does not own, including omitted keys.
	permissions.Admin = target.Permissions.Admin
	permissions.Api = target.Permissions.Api
	permissions.Realtime = target.Permissions.Realtime
	if !mask.Share {
		permissions.Share = target.Permissions.Share
	}
	// Legacy global file permissions are no longer manager-editable. Keep
	// their stored values intact instead of silently clearing them on PATCH.
	permissions.Modify = target.Permissions.Modify
	permissions.Create = target.Permissions.Create
	permissions.Delete = target.Permissions.Delete
	permissions.Download = target.Permissions.Download
	permissions.View = target.Permissions.View
	permissions.Configured = target.Permissions.Configured
	return nil
}

func validateManagerCreate(actor *users.User, user *users.User) error {
	if actor == nil || user == nil || !actor.UserManager {
		return fmt.Errorf("user-manager authorization is required")
	}
	if user.UserManager || user.ManagedBy != "" || len(user.ManagedSources) != 0 {
		return fmt.Errorf("user managers cannot assign management roles or ownership")
	}
	if user.LoginMethod != "" && user.LoginMethod != users.LoginMethodPassword {
		return fmt.Errorf("user managers may create password-login accounts only")
	}
	if strings.TrimSpace(user.Password) == "" {
		return fmt.Errorf("a non-empty password is required for manager-created accounts")
	}
	if err := validateManagerGlobalPermissions(actor, user.Permissions); err != nil {
		return err
	}
	if err := validateUserManagerScopes(actor, user.FrontendScopes); err != nil {
		return err
	}
	markManagerScopePermissionsConfigured(user.FrontendScopes)
	share := user.Permissions.Share && actor.Permissions.Share
	user.Permissions = users.MarkPermissionsConfigured(users.Permissions{Share: share})
	user.PermissionsFieldMask = users.GlobalPermissionsFieldMask{}
	user.LoginMethod = users.LoginMethodPassword
	user.OtpEnabled = false
	// Keep server-prefilled account defaults (lockPassword, disableSettings,
	// disableUpdateNotifications, showAdvancedProfile) intact. The raw request
	// validator rejects manager-supplied overrides for these fields.
	user.RequirePasswordChange = true
	user.UserManager = false
	user.ManagedBy = actor.Username
	user.ManagedSources = nil

	// Discard all backend-only or administrator-controlled state. The API
	// scopes remain the sole source of account file access and are converted
	// by CreateUserKeepingProfile after this validation.
	user.ID = 0
	user.Version = 0
	user.BackendScopes = nil
	user.BackendSourcePermissions = nil
	user.SourcePermissions = nil
	user.Tokens = nil
	user.ApiKeys = nil
	user.TOTPSecret = ""
	user.TOTPNonce = ""
	user.PasskeyCredentials = nil
	user.PinnedItems = nil
	user.EffectiveToolAccess = nil
	user.SidebarLinks = nil
	user.ToolAccess = nil
	return nil
}

func validateManagerPatch(actor, target *users.User, req *UserRequest) error {
	allowed := map[string]bool{
		"password": true, "requirePasswordChange": true,
		"locale": true, "darkMode": true, "viewMode": true, "preview": true,
		"sorting": true, "dateFormat": true, "gallerySize": true, "themeColor": true,
		"singleClick": true, "stickySidebar": true, "showHidden": true, "hideFileExt": true,
		"quickDownload": true, "fileLoading": true, "disableViewingExt": true,
		"disablePreviewExt": true, "customTheme": true, "showCopyPath": true,
		"showTypeColumn": true, "showCreationDateColumn": true, "hideFilesInTree": true,
		"deleteAfterArchive": true, "preferEditorForMarkdown": true,
		"showToolsInSidebar": true, "disableOnlyOfficeExt": true,
		"disableQuickToggles": true, "disableSearchOptions": true,
		"hideSidebarFileActions": true, "showSelectMultiple": true,
		"promptRightCloseButton": true,
	}
	for _, field := range req.Which {
		if field == "scopes" || field == "permissions" {
			continue
		}
		if !allowed[strings.TrimSpace(field)] {
			return fmt.Errorf("user manager is not allowed to change field %q", field)
		}
	}
	if state.FieldListIncludes(req.Which, "password") {
		// Every manager-issued password reset must require a change at next login.
		req.User.RequirePasswordChange = true
		if !state.FieldListIncludes(req.Which, "requirePasswordChange") {
			req.Which = append(req.Which, "requirePasswordChange")
		}
	} else if state.FieldListIncludes(req.Which, "requirePasswordChange") && !req.User.RequirePasswordChange {
		return fmt.Errorf("user managers cannot remove a required password change")
	}
	exception := isTomDirkException(actor, target)
	if state.FieldListIncludes(req.Which, "scopes") {
		// Quotas in a PATCH may only be unchanged echoes. Validate file
		// delegation independently, then compare with the stored quota policy.
		scopePermissions := append([]users.FrontendScope(nil), req.User.FrontendScopes...)
		for i := range scopePermissions {
			scopePermissions[i].Quota = nil
		}
		validateScopes := validateUserManagerScopes
		if exception {
			validateScopes = validateTomDirkExceptionScopes
		}
		if err := validateScopes(actor, scopePermissions); err != nil {
			return err
		}
		backend, err := users.APIScopesToBackend(req.User.FrontendScopes)
		if err != nil {
			return err
		}
		if err := state.PreserveManagedScopeQuotas(target.BackendScopes, backend); err != nil {
			return err
		}
		markManagerScopePermissionsConfigured(req.User.FrontendScopes)
	}
	if state.FieldListIncludes(req.Which, "permissions") {
		if err := validateManagerUpdatePermissions(actor, target, &req.User); err != nil {
			return err
		}
	}
	return nil
}

// userGetHandler lists users or returns one user by username. Numeric user IDs are not accepted.
// @Summary List users or get one by username
// @Description Returns all users (admins) or only the current user; with ?username=self, the logged-in user; with ?username=login, that user if permitted. Query id= is not supported.
// @Tags Users
// @Accept json
// @Produce json
// @Param username query string false "Login name, or 'self' for the current session user"
// @Success 200 {object} users.FrontendUser "User details or list of users"
// @Failure 400 {object} map[string]string "Bad Request"
// @Failure 403 {object} map[string]string "Forbidden"
// @Failure 404 {object} map[string]string "Not Found"
// @Failure 500 {object} map[string]string "Internal Server Error"
// @Router /api/users [get]
func userGetHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if strings.TrimSpace(r.URL.Query().Get("id")) != "" {
		return http.StatusBadRequest, fmt.Errorf("query parameter id is not supported; use username=self for the current user or username=<login>")
	}

	usernameParam := strings.TrimSpace(r.URL.Query().Get("username"))
	if usernameParam == "self" {
		u, err := state.GetUserByUsername(d.User.Username)
		if err == errors.ErrNotExist {
			return http.StatusNotFound, err
		}
		if err != nil {
			return http.StatusInternalServerError, err
		}
		u = PrepForFrontend(u)
		return RenderJSON(w, r, u.FrontendUser)
	}

	if usernameParam != "" {
		userValue, err := state.GetUserByUsername(usernameParam)
		if err == errors.ErrNotExist {
			return http.StatusNotFound, err
		}
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if !d.User.Permissions.Admin && userValue.Username != d.User.Username && !userManagerCanAccessTarget(d.User, &userValue) {
			return http.StatusForbidden, nil
		}
		userValue = PrepForFrontend(userValue)
		return RenderJSON(w, r, userValue.FrontendUser)
	}

	userList, err := state.GetAllUsers()
	if err != nil {
		return http.StatusInternalServerError, err
	}

	userListFE := make([]users.FrontendUser, 0, len(userList))
	for i := range userList {
		u := userList[i]
		u = PrepForFrontend(u)
		userListFE = append(userListFE, u.FrontendUser)
	}

	sort.Slice(userListFE, func(i, j int) bool {
		return userListFE[i].Username < userListFE[j].Username
	})

	if !d.User.Permissions.Admin {
		var visible []users.FrontendUser
		for _, fe := range userListFE {
			if d.User.UserManager && ((fe.Username != d.User.Username && fe.ManagedBy == d.User.Username && !fe.Permissions.Admin && !fe.UserManager) ||
				(d.User.Username == "tom" && fe.Username == "dirk.mueller" && fe.ManagedBy == "" && !fe.Permissions.Admin && !fe.UserManager)) {
				visible = append(visible, fe)
			} else if !d.User.UserManager && fe.Username == d.User.Username {
				visible = append(visible, fe)
			}
		}
		userListFE = visible
	}
	return RenderJSON(w, r, userListFE)
}

// userDeleteHandler deletes a user by username (query ?username=).
// @Summary Delete a user by username
// @Description Deletes a user identified by login name.
// @Tags Users
// @Accept json
// @Produce json
// @Param username query string true "Username"
// @Success 200 "User deleted successfully"
// @Failure 403 {object} map[string]string "Forbidden"
// @Failure 500 {object} map[string]string "Internal Server Error"
// @Router /api/users [delete]
func userDeleteHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	if username == "" {
		return http.StatusBadRequest, fmt.Errorf("username query parameter is required")
	}

	uVal, err := state.GetUserByUsername(username)
	if err == errors.ErrNotExist {
		return http.StatusNotFound, err
	}
	if err != nil {
		return http.StatusInternalServerError, err
	}
	givenUserId := uVal.ID

	if givenUserId == d.User.ID {
		return http.StatusForbidden, fmt.Errorf("cannot delete your own user")
	}

	if !d.User.Permissions.Admin && !userManagerOwnsTarget(d.User, &uVal) && !isTomDirkException(d.User, &uVal) {
		return http.StatusForbidden, fmt.Errorf("user manager may only delete accounts assigned to them or the explicit Dirk exception")
	}

	status, err := verifyActorPasswordForUserActions(r, d)
	if err != nil {
		return status, err
	}

	// Delete the user
	var managerAuthErr error
	if d.User.Permissions.Admin {
		err = state.DeleteUser(givenUserId)
	} else {
		err = state.DeleteUserAsActor(givenUserId, d.User.ID, func(actor, target *users.User) error {
			if !userManagerCanAccessTarget(actor, target) {
				managerAuthErr = fmt.Errorf("user-manager authorization changed before deletion")
			}
			return managerAuthErr
		})
	}
	if managerAuthErr != nil {
		return http.StatusForbidden, managerAuthErr
	}
	if err != nil {
		return ErrToStatus(err), err
	}
	activity.RecordUserMutation(r, toActor(d), activitydb.EventUserDelete, &uVal, nil)
	return http.StatusOK, nil
}

// usersPostHandler creates a new user.
// @Summary Create a new user
// @Description Adds a new user to the system. When the authenticated actor uses password login, they must send their current password in the X-Password header.
// @Tags Users
// @Accept json
// @Produce json
// @Param X-Password header string false "Actor's current password (URL-encoded); required for password-login actors"
// @Param data body users.User true "User data to create a new user"
// @Success 201 {object} users.User "Created user"
// @Failure 400 {object} map[string]string "Bad Request"
// @Failure 401 {object} map[string]string "Unauthorized - invalid or missing actor password when required"
// @Failure 500 {object} map[string]string "Internal Server Error"
// @Router /api/users [post]
func usersPostHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if !canManageUsers(d.User) {
		return http.StatusForbidden, nil
	}
	// Read the JSON body
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	// Parse the JSON into the UserRequest struct
	var req UserRequest
	// Seed with defaults so the decode below only overrides fields the request sent.
	state.PrefillUserProfileDefaults(&req.User)
	if err = json.Unmarshal(body, &req); err != nil {
		return http.StatusBadRequest, err
	}
	r.Body.Close()

	if req.User.Username == "" {
		return http.StatusBadRequest, errors.ErrEmptyUsername
	}

	if len(req.Which) != 0 {
		return http.StatusBadRequest, nil
	}

	if req.User.Password == "" && req.User.LoginMethod == "password" {
		return http.StatusBadRequest, errors.ErrEmptyPassword
	}
	if !d.User.Permissions.Admin {
		if err = validateManagerCreatePayload(body); err != nil {
			return http.StatusForbidden, err
		}
		if err = validateManagerCreate(d.User, &req.User); err != nil {
			return http.StatusForbidden, err
		}
	}

	// Extract plaintext password before creating user
	status, err := verifyActorPasswordForUserActions(r, d)
	if err != nil {
		return status, err
	}
	plaintextPassword := req.User.Password
	var finalPolicyErr error
	if d.User.Permissions.Admin {
		err = state.CreateUserKeepingProfile(&req.User, plaintextPassword)
	} else {
		err = state.CreateUserKeepingProfileAsActor(&req.User, plaintextPassword, d.User.ID, func(actor, final *users.User) error {
			if !actor.UserManager || actor.Username != d.User.Username || final.UserManager || final.ManagedBy != actor.Username || len(final.ManagedSources) != 0 ||
				final.LoginMethod != users.LoginMethodPassword || !final.RequirePasswordChange {
				finalPolicyErr = fmt.Errorf("final account violates delegated account policy")
				return finalPolicyErr
			}
			if policyErr := validateManagerGlobalPermissions(actor, final.Permissions); policyErr != nil {
				finalPolicyErr = policyErr
				return policyErr
			}
			finalPolicyErr = validateUserManagerScopes(actor, final.GetFrontendScopes())
			return finalPolicyErr
		})
	}
	if finalPolicyErr != nil {
		return http.StatusForbidden, finalPolicyErr
	}
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if dirErr := files.MakeUserDirs(&req.User, true); dirErr != nil {
		logger.Error(dirErr.Error())
	}

	activity.RecordUserMutation(r, toActor(d), activitydb.EventUserCreate, &req.User, nil)
	w.Header().Set("Location", "/settings/users/"+url.PathEscape(req.User.Username))
	return http.StatusCreated, nil
}

// nonAdminEditableFieldNameSet returns User.NonAdminEditable struct field names (e.g. "Locale", "Preview").
func nonAdminEditableFieldNameSet() map[string]struct{} {
	m := make(map[string]struct{})
	t := reflect.TypeOf(users.NonAdminEditable{})
	for i := 0; i < t.NumField(); i++ {
		m[t.Field(i).Name] = struct{}{}
	}
	return m
}

// frontendUserPatchableJSONFields lists JSON keys allowed in PATCH which (FrontendUser + password).
var frontendUserPatchableJSONFields = buildFrontendUserPatchableJSONFieldSet()

func buildFrontendUserPatchableJSONFieldSet() map[string]struct{} {
	out := make(map[string]struct{})
	collectStructJSONFieldTags(reflect.TypeOf(users.FrontendUser{}), out)
	out["password"] = struct{}{}
	return out
}

func collectStructJSONFieldTags(t reflect.Type, out map[string]struct{}) {
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if field.Anonymous && field.Type.Kind() == reflect.Struct {
			collectStructJSONFieldTags(field.Type, out)
			continue
		}
		tag := field.Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if name == "" {
			continue
		}
		out[strings.ToLower(name)] = struct{}{}
	}
}

// validatePatchWhich requires at least one FrontendUser JSON field name in which.
func validatePatchWhich(which []string) error {
	if len(which) == 0 {
		return fmt.Errorf("which must list at least one JSON field name to update")
	}
	for _, w := range which {
		w = strings.TrimSpace(w)
		if w == "" {
			return fmt.Errorf("which must not contain empty field names")
		}
		if strings.EqualFold(w, "all") {
			return fmt.Errorf("invalid which field %q", w)
		}
		if strings.EqualFold(w, "password") {
			continue
		}
		if _, ok := frontendUserPatchableJSONFields[strings.ToLower(w)]; !ok {
			return fmt.Errorf("unknown or read-only user field %q", w)
		}
	}
	return nil
}

// validateNonAdminSelfPatchWhich rejects self-service PATCH attempts that touch privileged fields.
// Non-admins may only update NonAdminEditable profile fields, plus password (with X-Password) and otpEnabled.
func validateNonAdminSelfPatchWhich(which []string) error {
	allowed := nonAdminEditableFieldNameSet()
	for _, w := range which {
		f := utils.CapitalizeFirst(strings.TrimSpace(w))
		if f == "" {
			return fmt.Errorf("which must not contain empty field names")
		}
		if strings.EqualFold(f, "PasskeyCredentials") {
			return fmt.Errorf("passkeys can only be managed through the passkey registration endpoints")
		}
		if strings.EqualFold(f, "Password") || strings.EqualFold(f, "OtpEnabled") {
			continue
		}
		if _, ok := allowed[f]; !ok {
			return fmt.Errorf("cannot update privileged user fields without admin permissions")
		}
	}
	return nil
}

// userPutOnlyNonAdminEditableFields reports whether req.Which lists exclusively NonAdminEditable fields,
// excluding Password.
func userPutOnlyNonAdminEditableFields(which []string) bool {
	if len(which) == 0 {
		return false
	}
	allowed := nonAdminEditableFieldNameSet()
	for _, w := range which {
		f := utils.CapitalizeFirst(strings.TrimSpace(w))
		if f == "" {
			return false
		}
		if strings.EqualFold(f, "Password") || strings.EqualFold(f, "PasskeyCredentials") {
			return false
		}
		if _, ok := allowed[f]; !ok {
			return false
		}
	}
	return true
}

// verifyActorPasswordForUserPut requires URL-encoded X-Password when the authenticated actor uses
// password login. Callers should invoke this only when the update requires re-authentication.
func verifyActorPasswordForUserActions(r *http.Request, d *Context) (int, error) {
	if d.User.LoginMethod != users.LoginMethodPassword {
		return 0, nil
	}
	encoded := r.Header.Get("X-Password")
	if encoded == "" {
		return http.StatusUnauthorized, fmt.Errorf("X-Password header is required to confirm your password")
	}
	plain, err := url.QueryUnescape(encoded)
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("invalid password encoding")
	}
	if plain == "" {
		return http.StatusUnauthorized, fmt.Errorf("X-Password header is required to confirm your password")
	}
	actor, err := state.GetUserByID(d.User.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if err := utils.CheckPwd(plain, actor.Password); err != nil {
		return http.StatusUnauthorized, fmt.Errorf("invalid password")
	}
	return 0, nil
}

// userPatchHandler updates an existing user's details.
// @Summary Update a user's details
// @Description Updates the details of a user identified by ID. which must list the JSON field names to update. When the authenticated actor uses password login, they must send their current password in the X-Password header unless the update only touches NonAdminEditable profile fields (not password). Any admin-only field requires confirmation.
// @Tags Users
// @Accept json
// @Param id query string false "user ID to update"
// @Param id query string false "usename to update"
// @Param X-Password header string false "Actor's current password (URL-encoded); required for password-login actors when updating password or any field outside NonAdminEditable"
// @Param data body users.User true "User data to update"
// @Success 204 "No Content - User updated successfully"
// @Failure 400 {object} map[string]string "Bad Request"
// @Failure 401 {object} map[string]string "Unauthorized - invalid or missing actor password when required"
// @Failure 403 {object} map[string]string "Forbidden"
// @Failure 500 {object} map[string]string "Internal Server Error"
// @Router /api/users [patch]
func userPatchHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return http.StatusBadRequest, err
	}
	defer r.Body.Close()

	var req UserRequest
	if err = json.Unmarshal(body, &req); err != nil {
		return http.StatusBadRequest, err
	}
	if err = validatePatchWhich(req.Which); err != nil {
		return http.StatusBadRequest, err
	}

	targetUsername := strings.TrimSpace(r.URL.Query().Get("username"))
	if targetUsername == "" {
		targetUsername = strings.TrimSpace(req.User.Username)
	}
	if targetUsername == "" && settings.Config.Auth.Methods.NoAuth {
		admin := settings.PasswordAdminUsername()
		targetUsername = admin
	}
	if targetUsername == "" && d.User != nil && d.User.Username != "" && d.User.Username != "anonymous" {
		targetUsername = d.User.Username
	}
	if targetUsername == "" {
		return http.StatusBadRequest, fmt.Errorf("username is required (?username= or in request data)")
	}

	uValue, err2 := state.GetUserByUsername(targetUsername)
	if err2 == errors.ErrNotExist {
		return http.StatusBadRequest, fmt.Errorf("user not found: %s", targetUsername)
	}
	if err2 != nil {
		return http.StatusInternalServerError, err2
	}
	isSelf := targetUsername == d.User.Username
	isManagedTarget := userManagerOwnsTarget(d.User, &uValue)
	isManagerExceptionTarget := isTomDirkException(d.User, &uValue)
	if !d.User.Permissions.Admin && !isSelf && !isManagedTarget && !isManagerExceptionTarget {
		return http.StatusForbidden, nil
	}
	if !d.User.Permissions.Admin && isSelf {
		if err = validateNonAdminSelfPatchWhich(req.Which); err != nil {
			return http.StatusForbidden, err
		}
	}
	if !d.User.Permissions.Admin && (isManagedTarget || isManagerExceptionTarget) {
		if err = validateManagerPatch(d.User, &uValue, &req); err != nil {
			return http.StatusForbidden, err
		}
	}
	if !d.User.Permissions.Admin && uValue.LockPassword && state.FieldListIncludes(req.Which, "password") {
		return http.StatusForbidden, fmt.Errorf("password changes are disabled for this user")
	}
	req.User.ID = uValue.ID
	req.User.Username = uValue.Username
	if state.FieldListIncludes(req.Which, "otpEnabled") && !req.User.OtpEnabled {
		req.User.TOTPSecret = ""
		req.User.TOTPNonce = ""
	}

	// Get the old user to check if permissions changed
	var oldUser *users.User
	userValue, err := state.GetUserByID(req.User.ID)
	if err == nil {
		oldUser = &userValue
	}
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("failed to get user: %w", err)
	}

	if d.User.LoginMethod == users.LoginMethodPassword && !userPutOnlyNonAdminEditableFields(req.Which) {
		var status int
		status, err = verifyActorPasswordForUserActions(r, d)
		if err != nil {
			return status, err
		}
	}

	if targetUsername == d.User.Username {
		if enfErr := settings.ValidateSelfUserUpdateNotEnforced(req.Which, state.GetEnforcedUserDefaults(), d.User); enfErr != nil {
			var locked settings.ErrEnforcedUserField
			if stderrors.As(enfErr, &locked) {
				return http.StatusForbidden, enfErr
			}
			return http.StatusBadRequest, enfErr
		}
		if scopeErr := settings.ValidateSelfUserUpdateScopesNotEnforced(req.Which, state.GetEnforcedSourcePermissions(), d.User); scopeErr != nil {
			var locked settings.ErrEnforcedUserField
			if stderrors.As(scopeErr, &locked) {
				return http.StatusForbidden, scopeErr
			}
			return http.StatusBadRequest, scopeErr
		}
	}

	var managerAuthErr error
	if !d.User.Permissions.Admin && (isManagedTarget || isManagerExceptionTarget) {
		err = state.UpdateUserPreservingScopeQuotasAsActor(&req.User, req.User.Password, d.User.ID, func(actor, target *users.User) error {
			if !userManagerCanAccessTarget(actor, target) || (target.LockPassword && state.FieldListIncludes(req.Which, "password")) {
				managerAuthErr = fmt.Errorf("user-manager authorization changed before update")
			} else {
				managerAuthErr = validateManagerPatch(actor, target, &req)
			}
			return managerAuthErr
		}, req.Which...)
	} else {
		err = state.UpdateUser(&req.User, req.User.Password, req.Which...)
	}
	if managerAuthErr != nil {
		return http.StatusForbidden, managerAuthErr
	}
	if err != nil {
		var locked settings.ErrEnforcedUserField
		var mismatch settings.ErrEnforcedUserValueMismatch
		var enforcedLink usersidebar.ErrEnforcedSidebarLinkRemoved
		var enforcedTool toolaccess.ErrEnforcedToolAccess
		if stderrors.As(err, &locked) || stderrors.As(err, &mismatch) || stderrors.As(err, &enforcedLink) || stderrors.As(err, &enforcedTool) {
			return http.StatusForbidden, err
		}
		return http.StatusBadRequest, err
	}

	// Revoke all API keys if API permission was removed
	if state.FieldListIncludes(req.Which, "permissions") && oldUser.Permissions.Api && !req.User.Permissions.Api {
		users.EachNamedToken(oldUser.Tokens, func(_ string, tokenInfo users.AuthToken) {
			if err := state.RevokeToken(tokenInfo.Token); err != nil {
				logger.Errorf("Failed to revoke API key: %v", err)
			}
			if err := state.RemoveApiToken(tokenInfo.Token); err != nil {
				logger.Errorf("Failed to remove api token: %v", err)
			}
		})
	}

	updatedUser, getErr := state.GetUserByID(req.User.ID)
	if getErr != nil {
		return http.StatusInternalServerError, getErr
	}
	changes := activity.UserUpdateChanges(oldUser, &updatedUser, req.Which, req.User.Password != "")
	if len(changes) > 0 {
		activity.RecordUserMutation(r, toActor(d), activitydb.EventUserUpdate, &updatedUser, changes)
	}
	return http.StatusNoContent, nil
}

// PrepForFrontend fills response-only fields for GET handlers. FrontendScopes are derived from
// persisted BackendScopes (GetFrontendScopes); they are not read from SQL and must not be written back as-is.
func PrepForFrontend(u users.User) users.User {
	u.FrontendScopes = u.GetFrontendScopes()
	u.Permissions = users.GlobalPermissionsOnly(u.Permissions)
	u.SourcePermissions = nil
	u.SidebarLinks = usersidebar.FrontendLinks(u.SidebarLinks, u.ShowToolsInSidebar)
	u.EffectiveToolAccess = toolaccess.EffectiveToolAccessMap(&u, state.EffectiveToolAccessDefaults())
	u.Password = ""
	u.ApiKeys = nil
	u.Tokens = nil
	u.OtpEnabled = u.TOTPSecret != ""
	u.TOTPSecret = ""
	u.TOTPNonce = ""
	u.PinnedItems = nil
	u.Locale = NormalizeLocaleForFrontend(u.Locale)
	for i := range u.PasskeyCredentials {
		u.PasskeyCredentials[i].PublicKey = ""
		u.PasskeyCredentials[i].AttestationType = ""
		u.PasskeyCredentials[i].AttestationFormat = ""
		u.PasskeyCredentials[i].Flags = users.WebAuthnCredentialFlags{}
		u.PasskeyCredentials[i].SignCount = 0
		u.PasskeyCredentials[i].ClientDataJSON = ""
		u.PasskeyCredentials[i].ClientDataHash = ""
		u.PasskeyCredentials[i].AuthenticatorData = ""
		u.PasskeyCredentials[i].PublicKeyAlg = 0
		u.PasskeyCredentials[i].AttestationObj = ""
	}
	return u
}

// normalizeLocaleForFrontend converts various locale formats to camelCase (e.g. zhCN, ptBR).
func NormalizeLocaleForFrontend(locale string) string {
	if locale == "" {
		return locale
	}

	lower := strings.ToLower(locale)

	specialCases := map[string]string{
		"cs":    "cz",
		"uk":    "ua",
		"zh-cn": "zhCN",
		"zh_cn": "zhCN",
		"zhcn":  "zhCN",
		"zh-tw": "zhTW",
		"zh_tw": "zhTW",
		"zhtw":  "zhTW",
		"pt-br": "ptBR",
		"pt_br": "ptBR",
		"ptbr":  "ptBR",
		"sv-se": "svSE",
		"sv_se": "svSE",
		"svse":  "svSE",
		"nl-be": "nlBE",
		"nl_be": "nlBE",
		"nlbe":  "nlBE",
	}

	if normalized, ok := specialCases[lower]; ok {
		return normalized
	}

	if len(locale) >= 4 {
		knownCamelCase := map[string]bool{
			"zhCN": true, "zhTW": true, "ptBR": true, "svSE": true, "nlBE": true,
		}
		if knownCamelCase[locale] {
			return locale
		}
	}

	parts := strings.FieldsFunc(lower, func(r rune) bool {
		return r == '_' || r == '-'
	})

	if len(parts) == 2 {
		first := parts[0]
		second := parts[1]
		if len(second) > 0 {
			second = strings.ToUpper(second[:1]) + second[1:]
		}
		normalized := first + second

		knownCompound := map[string]string{
			"zhcn": "zhCN", "zhtw": "zhTW", "ptbr": "ptBR",
			"svse": "svSE", "nlbe": "nlBE",
		}
		if normalizedVal, ok := knownCompound[normalized]; ok {
			return normalizedVal
		}
		return normalized
	}

	return lower
}
