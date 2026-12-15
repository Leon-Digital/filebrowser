# Public-share symlink containment: two independent boundaries

**Status:** engineering note / candidate design  
**Prepared by:** Leon-Digital (AI-assisted development and testing)  
**Scope:** public-share read paths in FileBrowser  
**Upstream context:** [gtsteffaniak/filebrowser#3482](https://github.com/gtsteffaniak/filebrowser/pull/3482)

## Summary

A normal user request can be constrained by the user's authorized source scope. A public share introduces another independent boundary: the concrete share root.

When symlinks are followed for a public share, a resolved path must remain inside all applicable boundaries:

1. the source root;
2. the owner's authorized source scope; and
3. the concrete public-share root.

The share root and the owner's scope are not interchangeable. A check against only one of them cannot prove the other.

## Threat model

Treat the filesystem as mutable and path components as potentially symlinked. A public share may contain:

- a symlink as the requested final component;
- a symlink in an intermediate parent component;
- a share root that is itself a symlink;
- a path resolution already present in a cache from a request with a different effective boundary.

The security property is not merely "the target remains under the source root". The target must remain inside the share root and the owner's authorized scope at the same time.

## Required resolution behaviour

For each public-share request:

- Normalize the stored share path against the owner's source scope. Both scope-relative and already scope-prefixed representations must resolve to one canonical index path.
- Resolve all relevant path components, not just the final component.
- Check the resolved target against the share-root boundary.
- Independently check it against the owner's source-scope boundary.
- Fail closed when a boundary cannot be resolved or compared.
- Preserve access to ordinary in-share symlinks whose targets remain inside every applicable boundary.

### Cache rule

A cached path is a cached resolution, not a cached authorization decision.

If the cache key represents the primary share boundary but not the outer owner boundary, the outer boundary must be rechecked on every cache hit as well as on cache misses. Alternatively, the cache key must include every boundary that affects authorization. A result accepted under a wider boundary must never be reused as authorization under a narrower one.

## Synthetic regression matrix

All fixtures use temporary directories and synthetic file contents. No production paths, accounts, credentials or NAS data are required.

| Case | Fixture | Expected result |
|---|---|---|
| In-share link | A link resolves to a file beneath the share root | Allow |
| Escaping leaf link | A child link points to a private sibling outside the share | Reject |
| Escaping parent link | An intermediate link redirects traversal outside the share | Reject |
| Share-root escape | The share root itself resolves outside the owner's source scope | Reject |
| Scope-relative share path | The stored share path is relative to the owner's scope | Normalize and enforce both bounds |
| Warm-cache outer-bound check | A resolution cached under a broader context is requested with a narrower owner bound | Recheck and reject |

## Evidence and limitations

- The isolated filesystem reproduction passed: **PASS_TWO_LEVEL_SYMLINK_BOUNDARY_REPRODUCTION**, with eight checks covering final-component, parent-component, in-share and share-root symlink cases.
- Candidate Go HTTP and resolver regression tests were added, including cache-hit and cache-invalidation cases.
- **Those Go regression tests have not been executed.** The MSI work area has no Go binary; its package inventory showed no installed golang package. The local container had Go 1.23.2, while the repository requires Go 1.27.0, and had no network access to obtain the required toolchain.
- The current PR head has no GitHub Actions run or check-runs. Successful runs from earlier commits are not evidence for the current head.
- Accordingly, compilation, the targeted Go test command, cross-platform behavior and the complete repository regression remain unverified. The filesystem reproduction is not a substitute for those tests.
- The current upstream PR #3482 was reviewed read-only; no upstream code was changed.
- No production system, real user account, private path or credential is part of the synthetic fixtures.

## Relation to upstream PR #3482

PR #3482 addresses directory-symlink classification in listings, including whether an in-scope symlinked directory should appear as a folder. That is a useful but separate concern.

The dual-boundary property described here is an authorization constraint for public shares. It should be reviewed independently rather than expanding a narrowly scoped listing-classification change without agreement.

## Candidate implementation notes

A focused implementation should:

1. carry both the primary share bound and the outer owner-scope bound through the request path;
2. apply both checks in the resolver used by resource listings and preview reads;
3. keep mutation-specific path resolution separate where the operation must preserve or resolve the leaf differently;
4. revalidate outer bounds on cache hits, or include them in the cache key;
5. add tests for both allowed and denied paths, including a warmed-cache case.

## Next step

Obtain a Go 1.27.x runner and execute the targeted tests against the current candidate. Only after they pass should the implementation be extracted into a minimal patch based on the current upstream branch and submitted for maintainer review.
