package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/share"
	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/preview"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
)

func createPublicShareSymlinkTestShare(t *testing.T, sourceRoot string, ownerID uint64, hash, sharePath string) {
	t.Helper()
	link := &share.Share{
		ShareSettings: share.ShareSettings{
			FrontendShareInfo: share.FrontendShareInfo{ShareType: "normal"},
			ShareLimits:       share.ShareLimits{SourceName: "Downloads"},
		},
		ShareColumns: share.ShareColumns{
			Hash: hash,
			Path: sharePath,
		},
		SourcePath: sourceRoot,
		UserID:     ownerID,
		Version:    1,
	}
	if err := state.CreateShare(link); err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
}

func TestPublicShareDirectoryListingsEnforceShareSymlinkBoundary(t *testing.T) {
	sourceRoot, owner := setupSubtitlesHTTPTest(t)
	shareRoot := filepath.Join(sourceRoot, "public")
	privateDir := filepath.Join(sourceRoot, "private")
	insideDir := filepath.Join(shareRoot, "inside")
	privateNested := filepath.Join(privateDir, "nested")
	for _, dir := range []string{insideDir, privateNested} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(insideDir, "allowed.txt"), []byte("PUBLIC-SYNTHETIC-ONLY\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(privateNested, "private-only.txt"), []byte("PRIVATE-SYNTHETIC-ONLY\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("inside", filepath.Join(shareRoot, "linked-inside")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "private"), filepath.Join(shareRoot, "linked-private")); err != nil {
		t.Fatal(err)
	}

	const hash = "public-share-symlink-boundary"
	createPublicShareSymlinkTestShare(t, sourceRoot, owner.ID, hash, "/public")

	endpoints := []struct {
		name    string
		path    string
		handler http.HandlerFunc
	}{
		{name: "full resource listing", path: "/public/api/resources", handler: withHashFile(publicGetResourceHandler)},
		{name: "compact items listing", path: "/public/api/resources/items", handler: withHashFile(publicItemsGetHandler)},
	}
	for _, endpoint := range endpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			for _, deniedPath := range []struct {
				name string
				path string
			}{
				{name: "symlink as final component", path: "linked-private"},
				{name: "symlink as parent component", path: "linked-private/nested"},
			} {
				t.Run("reject "+deniedPath.name, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodGet, endpoint.path+"?hash="+hash+"&path="+deniedPath.path, nil)
					rec := httptest.NewRecorder()
					endpoint.handler.ServeHTTP(rec, req)
					if rec.Code != http.StatusForbidden {
						t.Fatalf("status=%d body=%q; want 403", rec.Code, rec.Body.String())
					}
					if strings.Contains(rec.Body.String(), "private-only.txt") {
						t.Fatalf("private entry name leaked: %s", rec.Body.String())
					}
				})
			}

			t.Run("allow symlink within share", func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, endpoint.path+"?hash="+hash+"&path=linked-inside", nil)
				rec := httptest.NewRecorder()
				endpoint.handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "allowed.txt") {
					t.Fatalf("status=%d body=%q; want 200 with allowed.txt", rec.Code, rec.Body.String())
				}
			})
		})
	}
}


func TestPublicShareScopeRelativePathNormalizesBoundary(t *testing.T) {
	sourceRoot, owner := setupSubtitlesHTTPTest(t)
	shareRoot := filepath.Join(sourceRoot, "users", "alice", "public")
	insideDir := filepath.Join(shareRoot, "inside")
	if err := os.MkdirAll(insideDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(insideDir, "allowed.txt"), []byte("PUBLIC-SYNTHETIC-ONLY\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("inside", filepath.Join(shareRoot, "linked-inside")); err != nil {
		t.Fatal(err)
	}

	owner.BackendScopes = []users.BackendScope{{Path: sourceRoot, Scope: "/users/alice"}}
	if err := state.UpdateUser(owner, "", "backendScopes"); err != nil {
		t.Fatalf("UpdateUser backendScopes: %v", err)
	}

	const hash = "public-share-scope-relative-boundary"
	// The stored path is scope-relative rather than /users/alice/public.
	createPublicShareSymlinkTestShare(t, sourceRoot, owner.ID, hash, "/public")

	endpoints := []struct {
		name    string
		path    string
		handler http.HandlerFunc
	}{
		{name: "full resource listing", path: "/public/api/resources", handler: withHashFile(publicGetResourceHandler)},
		{name: "compact items listing", path: "/public/api/resources/items", handler: withHashFile(publicItemsGetHandler)},
	}
	for _, endpoint := range endpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, endpoint.path+"?hash="+hash+"&path=linked-inside", nil)
			rec := httptest.NewRecorder()
			endpoint.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "allowed.txt") {
				t.Fatalf("status=%d body=%q; want 200 with allowed.txt", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestPublicShareRootSymlinkCannotExpandOwnerScope(t *testing.T) {
	sourceRoot, owner := setupSubtitlesHTTPTest(t)
	aliceRoot := filepath.Join(sourceRoot, "users", "alice")
	bobPrivate := filepath.Join(sourceRoot, "users", "bob", "private")
	if err := os.MkdirAll(aliceRoot, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bobPrivate, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bobPrivate, "private-only.txt"), []byte("PRIVATE-SYNTHETIC-ONLY\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "bob", "private"), filepath.Join(aliceRoot, "public")); err != nil {
		t.Fatal(err)
	}

	owner.BackendScopes = []users.BackendScope{{Path: sourceRoot, Scope: "/users/alice"}}
	if err := state.UpdateUser(owner, "", "backendScopes"); err != nil {
		t.Fatalf("UpdateUser backendScopes: %v", err)
	}

	const hash = "public-share-root-symlink-owner-boundary"
	createPublicShareSymlinkTestShare(t, sourceRoot, owner.ID, hash, "/users/alice/public")

	endpoints := []struct {
		name    string
		path    string
		handler http.HandlerFunc
	}{
		{name: "full resource listing", path: "/public/api/resources", handler: withHashFile(publicGetResourceHandler)},
		{name: "compact items listing", path: "/public/api/resources/items", handler: withHashFile(publicItemsGetHandler)},
	}
	for _, endpoint := range endpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, endpoint.path+"?hash="+hash, nil)
			rec := httptest.NewRecorder()
			endpoint.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status=%d body=%q; want 403", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "private-only.txt") {
				t.Fatalf("entry outside owner scope leaked: %s", rec.Body.String())
			}
		})
	}
}

func TestResourcePostHandler_RejectsEscapingParentSymlinkMkdir(t *testing.T) {
	downloadsPath := setupPutHTTPTest(t)
	outside := filepath.Join(filepath.Dir(downloadsPath), "outside-mkdir")
	if err := os.MkdirAll(outside, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(downloadsPath, "evil")); err != nil {
		t.Fatal(err)
	}

	adminUser, err := state.GetUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/resources?source=Downloads&path=/evil/newdir&isDir=true", nil)
	rec := httptest.NewRecorder()

	status, handlerErr := ResourcePostHandler(rec, req, &requestContext{User: &adminUser})
	if status != http.StatusForbidden {
		t.Fatalf("status=%d err=%v", status, handlerErr)
	}
	if handlerErr == nil {
		t.Fatal("expected mkdir to be forbidden")
	}
	if _, err := os.Stat(filepath.Join(outside, "newdir")); !os.IsNotExist(err) {
		t.Fatal("mkdir escaped outside the source via symlink parent")
	}
}

func TestResourceDeleteHandler_RejectsEscapingIntermediate(t *testing.T) {
	downloadsPath := setupPutHTTPTest(t)
	if preview.GetService() == nil {
		if err := preview.StartPreviewGenerator(1, t.TempDir()); err != nil {
			t.Fatal(err)
		}
	}
	outsideDir := filepath.Join(filepath.Dir(downloadsPath), "outside-delete")
	if err := os.MkdirAll(outsideDir, 0755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outsideDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(downloadsPath, "evil")); err != nil {
		t.Fatal(err)
	}

	adminUser, err := state.GetUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/resources?source=Downloads&path=/evil/victim.txt", nil)
	rec := httptest.NewRecorder()

	status, handlerErr := resourceDeleteHandler(rec, req, &requestContext{User: &adminUser})
	if status != http.StatusForbidden {
		t.Fatalf("status=%d err=%v", status, handlerErr)
	}
	if handlerErr == nil {
		t.Fatal("expected delete to be forbidden")
	}
	got, err := os.ReadFile(victim)
	if err != nil || string(got) != "keep" {
		t.Fatalf("delete escaped: err=%v content=%q", err, got)
	}
}
