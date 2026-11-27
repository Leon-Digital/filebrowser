# Quantum Issue #3293 – separate GitHub Actions validation branch

Only public upstream code, the two-file scope-merge patch, and synthetic test data.

## Source and target
- Upstream: gtsteffaniak/filebrowser
- Base: dev/v2.1.4 @ 6b532ad0b89b403db373b157f6c81f7b7001cee7
- The workflow uses a clean upstream clone and two Git worktrees. It never writes to the original repository.
- All actions must run on a disposable GitHub-hosted Ubuntu runner. Do not mount the MSI's productive Docker socket.

## Publication plan
Create the public fork Leon-Digital/filebrowser, then create branch ci/issue3293-validation.
Copy this verification package into the root of that branch. The workflow file must be at
.github/workflows/issue3293-linux-docker.yml.
Enable Actions for the fork when GitHub requests it. Pushing the CI branch triggers a run.
Do not create a Pull Request as part of this test.

## Pass criteria
Download the workflow artifact and inspect summary.json and every named log. Require
summary status PASS, eight expected failures on the unmodified original source,
green patched regression and go vet/race package suites, official Docker builds of
both versions, image IDs, API/SQLite persistence on two restarts in a single patched
test container, and a sensitive original control where quota loss recurs.

## Restrictions
No private data, tokens, MSI/NAS paths, or production container mounts.
CI code and the upstream Dockerfile should be reviewed before running.
The Docker test scripts were created by Codex and have NOT yet been executed as a
complete Linux-Docker acceptance by this assistant. The workflow itself is prepared,
not run. A separate clean PR branch should eventually contain only two patch files.
