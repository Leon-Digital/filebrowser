# Scoped User Manager – Design and Security Contract

Status: approved for isolated development; not approved for production deployment.

## Goal

Add a distinct, server-enforced user-management capability to FileBrowser Quantum. Tom must be able to administer his own managed accounts without receiving global administrator rights.

## Agreed account-management policy

- Dirk remains the only global administrator.
- Tom receives the dedicated user-manager capability, not `permissions.admin`.
- Tom may create accounts. Newly created accounts are automatically assigned to Tom as their manager.
- Tom may list, inspect, edit and delete accounts assigned to him.
- The existing account `dirk.mueller` is an explicit exception: Tom may inspect and edit it, but the exception does not grant ownership of other Dirk-created accounts.
- Tom may not manage global administrator accounts, other user-manager accounts, or accounts assigned to Dirk.
- A manager cannot grant or change the user-manager role, manager ownership, managed-source allowlist, global administrator, API, or realtime privileges.
- Tom cannot access or change global Quantum settings, source definitions, defaults, activity administration, groups, or server configuration.

## Source and file-permission boundaries

- A manager may grant account scopes only within source roots explicitly assigned by Dirk to that manager.
- Every requested scope must be a descendant of a scope the manager himself can access. Path traversal, sibling paths, unknown sources, and unassigned sources are rejected server-side.
- File permissions granted to a managed account may not exceed the manager's own effective permissions for that source.
- The test source `/folder` is not eligible for management.
- Initial intended source allowlist for Tom: `/nas-gemeinsam` and `/nas-firma-tom`. This is a proposed initial configuration only; it must be confirmed against the actual user scopes and source configuration before activation. Current read-only container details show bind mounts `/nas-dirk`, `/nas-gemeinsam`, `/nas-firma-tom`, `/nas-tom`, and `/folder`; a separate structure diagnostic omitted `/nas-tom`, so the inventory is inconsistent. `/nas-tom` remains excluded from the manager allowlist until this discrepancy is reconciled. A bind mount alone does not grant management authority.
- The special account `dirk.mueller` retains its existing access policy: only `Firma (Tom)`, view and download enabled, modify/create/delete disabled. Tom may administer its account/password but may not widen its source scope or file permissions. Tom may not delete this exception account.

## Global account privileges for manager-created accounts

- `admin`, `api`, and `realtime` are always forced off for manager-created or manager-edited accounts.
- `share` may be granted only if the manager himself has share permission; otherwise it is forced off.
- A manager cannot change login providers, global defaults, group memberships, tool defaults, or other system-wide settings unless a separate capability is designed and approved later.

## Persistence and audit

- Manager role, manager ownership, and managed-source allowlist must persist in the existing SQL user-data JSON without destructive schema changes.
- Old user records must load with safe zero-value defaults.
- All successful user create/update/delete operations must continue to be recorded in the existing activity log with the acting username.
- Authorization must be enforced in backend handlers, not merely by hiding UI controls.

## UI requirements

- The Users page is available to global administrators and user managers.
- Managers see only accounts they own plus the explicit `dirk.mueller` exception.
- Global defaults, group management, activity administration, system settings and manager-role assignment remain administrator-only.
- The manager editor exposes only fields and sources the backend will accept.
- The UI is convenience, not a security boundary.

## Required focused tests

1. Admin behavior remains unchanged.
2. Manager can create, list, read, update and delete an account owned by that manager.
3. Manager cannot list/read/update/delete accounts owned by Dirk or another manager.
4. Manager can update `dirk.mueller` but cannot delete it or alter its source scope/file permissions.
5. Manager cannot self-promote, create another manager, create an admin, or grant API/realtime permissions.
6. Manager cannot assign `/folder`, an unassigned source, a scope outside its own scope, or a path-traversal scope.
7. Manager cannot grant file permissions beyond their own permissions.
8. Manager cannot call global settings, group, source-configuration or other admin-only endpoints.
9. Manager ownership and role survive SQL persistence/reload; legacy accounts load safely.
10. Audit records identify the actual manager actor.
11. Manager-issued password resets force a password change at the next login.
12. Manager-created accounts do not inherit globally default-enabled sources outside the manager's delegated allowlist.

## Deployment boundary

This branch is for implementation and CI only. No live Quantum database, container, Compose file, NAS ACL, proxy, or production configuration may be changed by this work. Production activation requires a separate explicit approval after code review, CI, focused security tests, backup/rollback planning, and a reviewed migration/configuration plan.
