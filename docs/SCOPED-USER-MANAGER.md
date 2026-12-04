# Scoped User Manager – Design and Security Contract

Status: approved for isolated development; not approved for production deployment.

## Validation status — 2026-12-03

Status: built and exercised in isolation; production installation remains unapproved.

The initial recheck confirmed the open draft at `95bead9f`, 55 changed files,
and no CI for that revision. The eight successful jobs of run 46304226518 belong
to `7cd9ebc`. An unchanged-tree commit `1b1b8eed` and a brief close/reopen did
not start CI. GitHub's Actions page explicitly reports repository Actions disabled
and refers the owner to Support; the cause is unknown. No workflow/security
setting was changed.

The later MSI project record supersedes the older intermediate report: existing
offline Go 1.27.4/Node 24.23.0 tooling, dependency caches, source snapshot, earlier
CGO/race tests and synthetic runtime tests were reused. The earlier conclusion
that no usable test route existed was corrected.

Targeted fixes in this development iteration:

- Named API tokens no longer inherit the separate user-manager capability.
- Final manager-created accounts are validated after all defaults and scope
  expansion, before persistence; conflicting enforced privileges cause 403.
- Source delegation also checks the existing user/group path-rule engine,
  including denied descendants. It rejects a whole subtree containing a path
  denied to the manager, without rewriting the existing access rules.
- Actor role, target ownership/privileges and applicable patch policy are checked
  again under the user mutation lock for delegated create/PATCH/delete.
- The directory picker translates manager-relative paths to source scopes and
  starts new scopes at the manager's own root. Administrators retain unrestricted
  editor behavior even when the manager flag is also set.
- Read-only session metadata is removed from manager-created UI payloads so the
  server does not reject normal account creation.

Executed checks on the final source overlays (original files verified by Git blob):

| Check | Result | Scope |
| --- | --- | --- |
| Backend regression | 1,214 pass events, 0 failures, 1 skip | Complete web, state, settings and access packages; offline CGO=0 |
| New and related Vue component tests | 12 passed | Actual user editor methods and existing profile-save tests |
| Backend build | PASS | Existing analytics/slim profile; no dependency changes |
| Vite build | PASS | Existing dependency lock and cached packages |
| Synthetic manager runtime | 39/39 PASS | Real login, assigned account creation/profile editing/deletion, forced password change, exception and foreign/admin denials, persistence/restart |
| Synthetic file/quota runtime | 74/74 PASS | File scopes, exception password reset, quota preservation/enforcement and restart |
| Combined new backend/frontend smoke | 15/15 PASS | Health, HTML/static asset, real login and restart |

The skipped test is `TestReserveQuota_accountedBatchAtomicOnFailure` in the
CGO-disabled state package; this is not a new successful native/race test.
The new runtime checks include the final mutation guards. All synthetic test servers were
stopped. Ten tested backend/frontend source blobs match code commit `78d79d6617c1282308b795edd8a98e799464627a`. No productive account, file, container or Docker engine was modified.

The first frontend build failed because the copied project used a cross-project
node_modules symlink; the next attempt exposed copied .bin symlinks. Restoring
the dependency layout, without changing application code or dependencies, yielded
the successful final build. A backend reporter initially read the wrong log name;
the existing passing regression log was re-counted without rerunning its tests.
The original failures and corrected reports remain available in the MSI project.

The isolated development candidate contains the slim binary, new frontend assets
and evidence. Binary SHA256:
`08e31a260926fcca499f471a6cb291b6135f898d4054fac426b679758bc904d1`.
Candidate archive SHA256:
`aa33add68f4e4acd9c0634d23c77d4a01afebcee35308b36ae87a215a5f76668`.

Limits and deployment preparation:

- This is an isolated native slim build, not a new production Alpine/MuPDF image
  or a new Docker/browser acceptance run. Existing baseline container/race results
  are retained as baseline evidence, not relabeled as tests of this iteration.
- Path-rule delegation is checked when scopes are granted or changed. Later
  administrator changes to the manager's access rules do not automatically rewrite
  previously granted managed-account scopes. Review those grants when changing
  the delegation policy.
- Forbidden file-permission toggles can still be selected in the editor; the
  server rejects excess rights. Improving this feedback is a comfort follow-up.
- Configure actual ownership and delegated sources individually using the existing
  admin editor; synthetic source/account assignments are not production policy.
- Before any production switch, build the chosen production image from the reviewed
  source, inspect real account/source mappings read-only, save a consistent current
  database/configuration backup and verify a restore path. Retain the quota1 image
  and restore the paired database/configuration if rolling back. Manager metadata
  uses existing user-data JSON; no destructive schema migration is introduced.
- Production installation still requires Dirk's separate approval. No merge or
  productive release was performed.

## Goal

Add a distinct, server-enforced user-management capability to FileBrowser Quantum. Tom must be able to administer his own managed accounts without receiving global administrator rights.

## Agreed account-management policy

- Dirk remains the only global administrator.
- Tom receives the dedicated user-manager capability, not `permissions.admin`.
- Tom may create accounts. Newly created accounts are automatically assigned to Tom as their manager.
- Tom may list, inspect, edit and delete accounts assigned to him.
- The existing account `dirk.mueller` is an explicit exception: Tom may inspect, edit and delete it within its separate source and permission limits; it remains unowned by Tom and grants no access to other Dirk-created accounts.
- Tom may not manage global administrator accounts, other user-manager accounts, or accounts assigned to Dirk.
- A manager cannot grant or change the user-manager role, manager ownership, managed-source allowlist, global administrator, API, or realtime privileges.
- Tom cannot access or change global Quantum settings, source definitions, defaults, activity administration, groups, or server configuration.

## Source and file-permission boundaries

- A manager may grant account scopes only within source roots explicitly assigned by Dirk to that manager.
- Every requested scope must be a descendant of a scope the manager himself can access. Path traversal, sibling paths, unknown sources, and unassigned sources are rejected server-side.
- File permissions granted to a managed account may not exceed the manager's own effective permissions for that source.
- The test source `/folder` is not eligible for management.
- Initial intended source allowlist for Tom's ordinary managed accounts remains `/nas-gemeinsam` and `/nas-firma-tom`. The explicit `dirk.mueller` exception has a separate display-name allowlist: `Tom`, `Gemeinsam` and `Firma (Tom)`. This exception does not widen Tom's ordinary `ManagedSources`. The code requires exact canonical mappings `Tom` → `/nas-tom`, `Gemeinsam` → `/nas-gemeinsam` and `Firma (Tom)` → `/nas-firma-tom`; mismatches fail closed. The actual production mapping must still be rechecked before deployment because the earlier inventory disagreed about `/nas-tom`.
- The special account `dirk.mueller` may be assigned only `Tom`, `Gemeinsam` and `Firma (Tom)`. `Dirk` and `/folder` remain excluded. Tom may edit subpaths and all five source-specific file permissions, subject to his own corresponding source scope and effective file-permission ceilings. Global `admin`, `api` and `realtime` privileges are immutable for Tom: explicit attempts to change them in either direction are rejected, and omitted values are preserved on partial permissions PATCH. The existing global-share rule still applies (Tom cannot newly grant share permission he does not already have). Tom may delete this account only after confirming his own password.

## Global account privileges for manager-created and manager-edited accounts

- Manager-created accounts receive `admin=false`, `api=false` and `realtime=false`.
- On manager PATCH operations, `admin`, `api` and `realtime` are not manager-editable. Explicit changes in either direction are rejected; omitted values are copied from the stored target so a partial permissions PATCH cannot clear existing privileges through JSON zero-value decoding.
- `share` may be newly granted only if the manager himself has share permission. If the share key is omitted from a partial PATCH, the target's stored value is preserved.
- Deprecated global file-permission flags are not manager-editable. A manager PATCH preserves their stored values; source-specific file permissions are the supported mechanism.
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
4. Tom can update `dirk.mueller` only within the fixed `Tom`/`Gemeinsam`/`Firma (Tom)` source allowlist, can edit subpaths and source-specific file rights within his own ceilings, and can delete it after password confirmation.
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


## Delegated profile editor follow-up (2026-12-03)

The existing UserEditPreferences/UserProfilePreferences flow is now available to scoped managers for their assigned accounts and the explicit tom -> dirk.mueller exception. No new profile fields were introduced. Existing language/theme, listing, preview, viewer, sidebar, search and file-loading preferences use the existing user-edit session and PATCH diff/save path.

The manager PATCH allowlist additionally accepts seven existing presentation fields: showToolsInSidebar, disableOnlyOfficeExt, disableQuickToggles, disableSearchOptions, hideSidebarFileActions, showSelectMultiple and promptRightCloseButton. Showing tools in the sidebar does not grant tool access. Account/security fields, groups, tool overrides, sidebar-link administration, scopes/quotas and global permissions remain separately protected. The nested preferences dialog hides account/permission controls for managers and locks deleteWithoutConfirming, debugOffice and newFileTemplate; a server-side allowlist rejects direct attempts to write these fields. Administrator behavior remains unchanged.

Focused checks actually completed for this follow-up: two new backend test groups (28 pass events including subtests; 0 failures), three UI component/session save-and-reload checks, slim/analytics backend build and Vite frontend build. Profile tests retain stable account ID, manager ownership, source paths/file rights and quota identity/limit; negative mixed patches cannot partially change locale. No full regression rerun. Initial fixture corrections: use the accounted quota meter with indexing disabled; supply state.sources in the UI fixture; use a valid empty tool-access payload to reach authorization rather than unknown-tool validation. The new browser pass is still pending; the earlier browser acceptance belongs to code 78d79d6.

### Username rename: deliberately not enabled

Current HTTP PATCH replaces request username with the stored login name. Existing UserEdit only offered username input during creation. Merely exposing that input or allowing the field would not implement safe renaming.

The existing state.commitUserUpdate/renameUserInAccess path writes the SQL user row, group membership and allow/deny rules separately, with compensating writes on failure. This is not an atomic transaction and a failed rollback can leave the stores inconsistent. In addition, ShareSettings.AllowedUsernames contains name-based share ACL entries that the existing rename path does not update; shares have authoritative in-memory state in package state. Manager ownership is also stored as a name (managedBy). Stable user IDs already protect share ownership, tokens and activity ownership, but do not solve the name-based ACLs.

Therefore scoped-manager username changes remain forbidden server-side, including dirk.mueller. Existing manager records now show the login name read-only with a clear explanation. No partial rename, delete-and-recreate workaround, alias or new display-name field was introduced.

Smallest safe next implementation: a single explicit rename operation using stable target ID plus expected old name; validate syntax and uniqueness and reject reserved/protected identities and names with dangling access references; recheck current actor/target under the existing user lock; update user row, group/path/share ACL references and necessary manager references in one SQL transaction with a defined lock order for authoritative access/share memory; publish caches only after commit. Add collision, rollback/fault and old-login/new-login checks. This is a separate central persistence change, not a cosmetic manager-dialog patch, and needs its own targeted database/reference tests. Until then retain the immutable login and use the completed profile/password/source management. This limitation means the requested functional completion including renaming is not yet achieved.

Follow-up save guard: delegated profile diffs also omit deleteWithoutConfirming, debugOffice and newFileTemplate when the shared form normalizes absent values. The focused UI save/reload checks assert that these fields, permissions, ownership and scopes are not submitted for a profile-only edit; all three checks and the frontend build pass after this guard. Backend source is stored in its tested gofmt form.


Browser finding on 7df2377: profile.test retained single-field saves, but consecutive dark-mode/language/listing edits retained only the final edit. This is a failed new browser acceptance case, not a passed profile workflow. The new mounted Vue regression reproduces the lost earlier values before the fix (the earlier method/session tests did not exercise computed caching). UserEditPreferences now receives a fresh shallow session snapshot on notifications so its computed v-model refreshes. All four targeted profile UI tests and the affected Vite build pass after the change; the backend is unchanged and its passing focused tests/build were not repeated. A corrected browser run is still required.


## Profile browser follow-up — 2026-12-03

The corrected synthetic browser run `qsm-profile-315b4b71a2f7` used code commit `51e7efb8529cde4a75f8958d5fe4005141849ed1` and rootfs SHA256 `ba6d728415fd8d3ebe608c35d7f04518fcc17dfa2ca66edcc9cf42a94ffd2dd4`. The profile-editing browser case **passed** after the reactive-session fix; this does not implement username renaming or approve production deployment.

As synthetic manager Tom, three consecutive changes (dark mode off, language English, right-aligned dialog close on) were saved together for both the owned `profile.test` account and the protected `dirk.mueller` exception. After full page reload and reopening each profile, all three values remained. The manager list contained only these two eligible accounts. Existing login names remained read-only; the exception editor exposed no source, file-permission, ownership or delete controls.

An independent synthetic administrator readback confirmed unchanged access: `profile.test` remained managed by Tom with only `Gemeinsam /band/chor`, and `dirk.mueller` retained empty ManagedBy and only `Firma (Tom) /`. Both retained view/download access with modify/create/delete disabled, and no administrator, API, realtime or user-manager rights. The protected no-confirmation delete option remained disabled in the manager preferences dialog. The lab browser was logged out after the checks. No new password, rename or quota browser case was performed; the targeted backend profile/authorization/quota-preservation evidence was reused.

The previously failing multi-edit case on `7df2377` remains recorded as a failure, followed by its reproduced mounted Vue test and fix. Current focused UI results are 4/4 passing plus Vite build success; unchanged backend results are 28 pass events including subtests plus backend build. No routine full regression or new CI success is claimed.

The operator-provided FINAL matched this run/code/rootfs/container and confirmed `test_container_stopped=true`, `own_forwarding_removed=true`, `existing_container_states_unchanged=true`, `docker_cleanup_performed=false`, `exit_code=0`. Subsequent read-only checks found no listener on 18792 and staging counts 5 containers (2 running, 3 stopped), 5 images. Objects were retained; no Docker cleanup or production mutation occurred.

Username renaming is still **not implemented**: atomic migration of username-based group/path/share ACL references and authoritative in-memory state is required. Immutable login names remain the safe interim behavior. The full functional assignment remains open; PR #1 stays draft and unmerged, and a production candidate/mapping/consistent backup and rollback plan still precede Dirk's separate installation approval.


## Completion-round decision and production preparation — 2026-12-03

The first usable version deliberately keeps immutable login names, using the explicitly permitted safe interim behavior. A fresh code review found another mutable username reference: `Share.UserDownloads` and the username argument to `IncrementShareDownloadCount`. Renaming without migrating it could reset or misattribute per-user download limits. Relevant mutable references therefore include the login row, ManagedBy in other user rows, group membership, path allow/deny lists, share AllowedUsernames, and per-user share counters. Stable-ID owner/token/activity references are distinct; historical audit text must not be rewritten as though it were an ACL.

A safe implementation is possible, but it is a central identity transaction rather than a small remaining form change. `SQLStore.BeginTx` exists, while current group/rule/share persistence helpers execute through sql.DB independently. Merely adding BeginTx around them would not enlist their writes. Access rules/groups and shares have separate authoritative memory and mutexes; share updates currently mutate the live pointer before SaveShare. A rename would require a complete mutation plan, transaction-bound writes, established users/share/access lock ordering, stale-request handling, and publication/invalidation only after successful commit. The old compensating rename path is not reused or exposed.

No application backend/frontend changes are made in this completion round, and no rename success, rollback, old/new login or new browser result is claimed. Existing focused tests and the passed V4 profile browser run remain the application evidence; routine reruns are unnecessary. Fixed usernames are a declared functional limitation, not completion of the requested rename operation.

`verification/scoped-candidate/build_candidate_image.py` prepares an offline Docker/OCI image from the exact archived quota1 runtime and the tested V4 application files. Both archive hashes, the base image ID, layer contents and the tested binary are pinned. The appended layer replaces the whole frontend using an OCI opaque-directory marker; runtime configuration is retained apart from additive provenance labels. Assembly is deterministic, and the output reports distinct image ID, OCI manifest digest and archive SHA256. A registry RepoDigest is not invented. Three targeted packaging tests passed, including altered-input and unsafe-archive rejection. These are packaging tests, not repeated application tests.

The original quota1 production build used CGO/MuPDF, whereas the currently tested backend is Slim/CGO-disabled. Retaining FFmpeg and the base filesystem does not restore MuPDF features in that binary. This difference remains an explicit production-candidate limitation to resolve or assess before installation. The existing binary's internal version text also remains qsm-review, with identity established by its code/content hashes and image labels.

The exact archived stable input (Actions run 46144595831, artifact 15262858909) was downloaded and verified: ZIP SHA256 `3a96687e04c42ac7617f34f1e740b4cf7d77e5705f3a28ebf08b39685fac02e1`, base image ID `sha256:4032e9fbb632fab82c409fb9c30a0481ab048753520f760b4a7ea05ea83bcca2`, matching the read-only production image identity. Actual final image assembly/runtime verification and authenticated real-account/source mapping are still pending local access/transfer. No image ID, deployment or completed production readiness is claimed prematurely. The private operational README contains the install/consistent-backup/rollback draft; no real user data, passwords or private operational configuration is published here. PR remains draft and unmerged, and production is unchanged.


### Complete static candidate build (4 December 2026)

The earlier CGO/MuPDF gap is resolved at build/test level. The same application revision `51e7efb8529cde4a75f8958d5fe4005141849ed1` was reconstructed from existing sources and overlays: all 604 tracked Go/module files matched canonical Git blob IDs. Existing offline go-fitz v1.28.3 and SQLite-CGO dependencies were verified against go.sum; existing compiler components were staged without installing packages or expanding permissions.

A full static CGO=1 build with `analytics,mupdf,netgo,osusergo` passed, using Go 1.27.4 and existing GCC 14. The focused profile/authorization groups, one existing manager-creation test that excludes foreign default-enabled sources, and a real synthetic PDF-to-JPEG render passed: 30 pass events including subtests, not 30 independent test functions. Version execution and absence of an ELF interpreter were checked. This uses static glibc rather than the original musl build; the required actual Alpine image startup check has now passed. The new synthetic PDF fixture is under `verification/scoped-candidate/preview_mupdf_candidate_test.go.fixture`; it was added via a Go overlay without changing the application sources. No broad regression or frontend rebuild was performed.

The final full candidate preserves the verified quota1 runtime layers/configuration and all 80 previously tested V4 frontend files. Only the application binary differs from the V4 lab rootfs. The packager now uses deterministic gzip and publishes complete files atomically, staying within the existing job file limit. Three focused packaging tests passed, including gzip round-trip and tampered-input/path rejection. A preliminary Slim archive is superseded and must not be used for installation.

| Artifact | Verified identity |
| --- | --- |
| Tag | leon/filebrowser:v2.1.0-stable-quota1-qsm1 |
| Full binary SHA256 | 64aab5cc41fa51d9e69eba4f816877a02f55bd63184500e722506841c94ea25b |
| Full rootfs SHA256 | fee478fbf69963677a3926a21d3092921998d42ae28539f510e7330e5535c028 |
| Image ID | sha256:4344d919ea28cbe7edd0be4eb3b518632c7e40726fe519fc026adcc2066dbf1b |
| OCI manifest digest | sha256:252a12f8f111c3f9cfa9a4b7b012f5c0d2a828752af3cee7e5047add850b6ba5 |
| Compressed archive SHA256 | b3f8a335c05d7f746599655ecf4fbc0b430d37aa9954e63f84b8199dcc88b080 |
| Compressed archive size | 90,496,784 bytes |
| Registry RepoDigest | None; no registry push |

Assembly completed successfully twice with identical output bytes. The exact final image has now passed the automatic isolated rootless runtime check. The operator's matching FINAL reports `PASS_SYNTHETIC_IMAGE_SMOKE`, with the same application revision, image ID and archive SHA256 shown above.

The successful runtime check confirms:
- Exact synthetic seed contents and numeric ownership/private permissions read back before startup. The existing volume mountpoint retains its Docker-owned root metadata; seed children remain 1000:1000 with private file/directory modes.
- Successful final-image startup and HTTP health 200.
- Synthetic administrator login and authenticated account readback.
- Served frontend content matching the previously tested V4 JavaScript SHA256 `ea16272ca8eade432f8d7b7acd9e0a192eb9caf15b84d4d00631b41507469116`.
- FFmpeg and FFprobe 9.0.2 executable inside the image, and application version/revision verified.
- IPv4-loopback-only forwarding, automatic clean container stop with exit 0, removal of only its own forwarding, unchanged existing container running states, and no Docker cleanup.

The same synthetic container, volume, network and image were reused after targeted harness fixes; no extra Docker objects were created during those retries. Earlier failures occurred before application startup: Docker archive-mode handling of Config.User, an inaccessible inherited working directory during readback, and an incorrect assumption about metadata of an existing extraction-root directory. The private starter was corrected without changing the application/image, host account permissions, Docker privileges or production. Three focused copy/readback tests cover the final metadata handling, including negative cases. These are harness checks, not a new broad application regression.

Authenticated production UI inspection and a filtered local configuration inventory were completed read-only. Private individual account/source mapping and the consistent-backup/install/rollback plan are prepared on the operator's system. No actual user details or private paths are published here.

Recommendation: the identified candidate is suitable for a controlled deployment subject to the operator's separate explicit approval, fresh consistent backup and final active-Compose/mount preflight. No further routine test campaign is required for this unchanged candidate, and these technical suites are not run for every new user account; individual ownership, source/path and file-right assignments still require checking.

Login names remain fixed as the explicitly allowed interim limitation; username renaming is not implemented. The successful earlier manual profile-browser run and this automatic final-image API/content check are separate evidence. PR remains draft/unmerged; production remains unchanged and is neither installed nor approved by this result.

### Expanded Tom → Dirk exception (2026-12-04)

This section supersedes the earlier read-only restriction for `dirk.mueller`. It applies only to the exact user-manager account `tom` and the exact target account `dirk.mueller`; the target remains unowned (`ManagedBy` stays empty).

- Tom can edit the target's existing regular profile and password fields, assign or change individual source scopes, set subpaths and source-specific file permissions, and delete the account.
- The exception source allowlist is exactly `Tom`, `Gemeinsam` and `Firma (Tom)`. `Dirk`, `folder` and every other source are rejected server-side.
- The names must resolve to the exact canonical paths `/nas-tom`, `/nas-gemeinsam` and `/nas-firma-tom`; a requested source with an unexpected mapping is rejected. Source paths are also bounded by Tom's own corresponding backend scopes, and per-source permissions remain capped by Tom's effective permissions.
- Global administrator, API and realtime privileges are immutable for Tom. Explicit changes in either direction are rejected, and omitted values are restored from the stored target on partial permissions PATCH. The existing global-share rule applies: Tom may newly grant share only if he already has it. The user editor does not expose global permission controls to managers.
- Quota assignment/change remains prohibited. Existing quota policy continues through the established preservation guard.
- Delete requires the acting manager's current password and a fresh authorization check under the user mutation lock. Other managers cannot use the exception.
- The UI exposes only the three allowed sources that are also present in Tom's own source scopes, and exposes the delete action only for this exact exception.

The name `Tom` is now explicitly approved for this exception. This does not claim that its production display-name-to-mount mapping has been verified: the earlier inventory discrepancy around `/nas-tom` remains a deployment preflight item. Synthetic tests use a fixture mapping; the live MSI and production account/source assignments are not changed by this code work.

### Partial permissions PATCH hardening (2026-12-04)

A focused review found that the state update replaces the complete `Permissions` struct. A partial PATCH could therefore decode omitted boolean fields as false and unintentionally clear an existing API or realtime privilege.

`validateManagerUpdatePermissions` now uses the JSON field-presence mask, rejects explicit changes to `admin`, `api` and `realtime`, and restores omitted global values from the stored target before persistence. It also preserves legacy global file-permission values and keeps the existing share-grant ceiling. The same validation is repeated inside the locked mutation callback.

The focused backend HTTP test `TestUserManagerHTTPExceptionAllowsScopedAccountManagement` passed in the offline CGO-disabled environment: gofmt passed; 10 subtests passed, including partial-PATCH preservation, rejection of attempts to remove existing API/realtime rights, the three-source allowlist, denial of `Dirk` and `folder`, cross-manager denial and password-confirmed deletion. No failures. No Docker socket, NAS mount, production database or live Quantum instance was available to the job.

This is a source/PR change only. No new image was built, no CI success is claimed (repository Actions remain disabled), and production was not changed. The installed QSM1 candidate remains based on the earlier packaged application revision and does not acquire this follow-up until a separately reviewed candidate is built and explicitly approved for deployment.
