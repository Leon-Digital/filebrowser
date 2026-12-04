package access

import (
	"strings"

	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
)

// CanDelegateScope requires access to the entire requested subtree. A new
// username does not inherit the manager's user/group-specific deny rules.
// Checking the root alone would therefore let the manager bypass a child deny.
func (s *Storage) CanDelegateScope(sourcePath string, scope utils.IndexPath, username string) bool {
	scope = s.checkPathForSource(sourcePath, scope).AsDirectory()
	paths := []utils.IndexPath{scope}
	s.mux.RLock()
	for key := range s.AllRules[sourcePath] {
		candidate := utils.IndexPathFromNormalized(key, true)
		if strings.HasPrefix(candidate.RuleKey(), scope.RuleKey()) {
			paths = append(paths, candidate)
		}
	}
	s.mux.RUnlock()
	for _, candidate := range paths {
		if !s.Permitted(sourcePath, candidate, username) {
			return false
		}
	}
	return true
}
