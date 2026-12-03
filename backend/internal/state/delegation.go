package state

import (
	"fmt"

	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
)

// ValidateDelegatedPathAccess complements per-source permission and scope checks
// with the existing access-rule engine. It does not modify access rules.
func ValidateDelegatedPathAccess(sourcePath, scope, username string) error {
	if accessDb == nil {
		return nil
	}
	indexPath, err := utils.ParseSanitizedIndexPath(scope, true)
	if err != nil {
		return err
	}
	if !accessDb.CanDelegateScope(sourcePath, indexPath, username) {
		return fmt.Errorf("requested scope includes a path denied to the manager")
	}
	return nil
}
