package state

import "github.com/gtsteffaniak/filebrowser/backend/internal/database/users"

// UserMutationGuard runs under usersMux with current actor and target snapshots.
// Guards must not call public user getters or mutations, which take the same lock.
type UserMutationGuard func(actor, target *users.User) error

func checkUserMutationGuardLocked(actorID uint64, target *users.User, guard UserMutationGuard) error {
	if guard == nil {
		return nil
	}
	actor, err := loadExistingUserLocked(&users.User{ID: actorID})
	if err != nil {
		return err
	}
	return guard(actor, target)
}

func CreateUserKeepingProfileAsActor(user *users.User, password string, actorID uint64, guard UserMutationGuard) error {
	return CreateUserKeepingProfileValidated(user, password, func(final *users.User) error {
		return checkUserMutationGuardLocked(actorID, final, guard)
	})
}

func UpdateUserPreservingScopeQuotasAsActor(user *users.User, password string, actorID uint64, guard UserMutationGuard, fields ...string) error {
	return updateUserGuarded(user, password, true, actorID, guard, fields...)
}

func DeleteUserAsActor(id, actorID uint64, guard UserMutationGuard) error {
	return deleteUserGuarded(id, actorID, guard)
}
