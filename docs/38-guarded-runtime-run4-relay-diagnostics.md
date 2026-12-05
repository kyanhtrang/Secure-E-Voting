# Guarded runtime Run #4: failure preservation and targeted diagnostics

Review base: `f30b15b9bc84c6f2dcceee41654c97c7e13ae4ad`, branch
`feat/guarded-local-runtime`, 2026-12-05. Changes remain uncommitted.

**The diagnostic and cleanup defects are corrected. The underlying live relay
failure is not yet identified. This patch's full GitHub CI verification is NOT
RUN. No real Linux/Docker/PostgreSQL reproduction or local deployment is claimed.**

## Evidence retrieved

The authenticated GitHub connector retrieved the complete 1,110-line job log
(103,354 characters), including the entire failing step and preceding setup,
regression and native signer steps:

- [Run #4](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/47511025024)
- [Failed guarded-local-runtime job](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/47511025024/job/145646073175)
- Commit: `f30b15b9bc84c6f2dcceee41654c97c7e13ae4ad`, trigger: push.
- Ubuntu 24.04 image version `20261129.29.1`.

The existing commit's hosted backend regression passed **1308 tests**; native
Go 1.25.14 signer tests/build and frontend/browser steps also passed. These are
historical results for that commit, not validation of this uncommitted patch.

Relevant sanitized log sequence:

```text
10:48:32.9960386 PASS guarded_local_runtime checkpoint=container_voting_secret
10:48:33.1880958 PASS guarded_local_runtime checkpoint=container_ra_inspect
10:48:33.3694581 PASS guarded_local_runtime checkpoint=container_voting_inspect
10:48:33.3695643 PASS guarded_local_runtime checkpoint=containers
10:48:33.9998507 PASS guarded_local_runtime checkpoint=cleanup
10:48:33.9999005 FAIL guarded_local_runtime stage=relay predicate=unavailable category=assertion_error
```

The complete step has no inner relay exception, failed guard identifier, worker
diagnostic, safe errno or runtime metadata that would distinguish the possible
failure sites. No raw logs, environment dump or arbitrary exception output is
copied into this repository or uploaded as an artifact.

## Confirmed source findings versus unknown runtime cause

`unavailable` is emitted by [failure()](../scripts/guarded_local_runtime_ci.py)
when the exception lacks a recognized `container_predicate`. It is a formatter
fallback, not the name of an assertion. `assertion_error` describes **every
non-psycopg exception**, including OS errors; it does not establish that an
AssertionError or any particular require() failed.

Before this patch, the occupied-listener startup probe caught every Exception
and executed:

```python
require(getattr(error,'container_predicate',None) == 'relay_listener'
        and not refused.children, 'OWNERSHIP')
```

An unexpected network, endpoint, readiness or cleanup error therefore became a
new unannotated ReviewRefused, hiding the original predicate. An offline
regression reproduces that exact diagnostic loss. The neighboring assertions
verify that the occupied fixture is still 127.0.0.1:55433 and that startup did
not unexpectedly succeed. All remain enforced, with individual fixed labels.

There is a second indistinguishable path: controller/account lookup, worker
binary verification, source permissions and journal setup previously contained
unannotated checks **before** start_all(). Those failures also format as
`unavailable`. Thus the old log cannot prove whether the observed failure was
constructor initialization or a masked partial-startup error. It was before
the successful relay checkpoint and before SQL bootstrap; shutdown of the
partial probe is also inside this phase. The successful cleanup checkpoint
proves the outer CI cleanup finished, not that relay startup was successful.

Possible source/ancestor permissions, account metadata, worker binary ownership,
Docker endpoint semantics, worker readiness or partial shutdown issues remain
**hypotheses**. No permission relaxation, recursive chmod/chown, source relocation,
gateway adjustment or runtime workaround was made without evidence.

## Exact correction

1. Extract the occupied-port probe into `verify_partial_startup()`. It accepts
   only the deliberate OSError EADDRINUSE with `relay_listener`; any other error
   is re-raised unchanged. It still requires no remaining children, the exact
   preserved loopback fixture, and rejection of unexpected startup success.
2. Always close that supervisor in finally, including unexpected startup
   success. Keep it in the outer controller's `transport` slot until the probe
   completes. If stop/identity verification refuses cleanup, outer cleanup
   fails before removing database containers beneath an unmanaged worker.
3. Annotate initialization checks with fixed allowlisted predicates while
   preserving all existing conditions. Source owner, world-write and group-write
   restrictions are split into equivalent individual checks, not relaxed.
4. Annotate cleanup refusal as `relay_cleanup`; no swallowed cleanup can become
   success. Successful outer cleanup restores the original failing stage.
5. Refresh only source_digest in the existing public plan. Version, identifiers,
   network/ports, image pin and review-only/execution_ready=false remain unchanged.

New diagnostic predicates cover:

| Check | Fixed predicate |
|---|---|
| Hosted authorization | relay_hosted_guard |
| Fixed system worker interpreter and binary ownership | relay_worker_binary |
| Linux/root controller | relay_controller |
| Exact distinct UID/GIDs, names, primary groups, shell, home | relay_accounts |
| No Docker/sudo/adm membership | relay_account_groups |
| Source stat, owner, writable bits | relay_source_metadata / relay_source_owner / relay_source_world_write / relay_source_group_write |
| Root-private exclusive journal | relay_journal |
| Boot identity observation | relay_boot_identity |
| Initial supervisor construction fallback | relay_initialization |
| Occupied fixture / unannotated startup fallback | relay_partial_listener / relay_partial_startup |
| Unexpected success / remaining children / altered fixture | relay_partial_expected_denial / relay_partial_rollback / relay_partial_listener_preserved |

Existing endpoint, network, reachability, identity, listener, startup, lease and
cleanup labels are preserved. No raw paths, IDs, Docker rows, environment,
credential material, errno text, SQL, parameters, traceback or exception message
is added to diagnostics. For example, a source permission failure would now be:

```text
PASS guarded_local_runtime checkpoint=cleanup
FAIL guarded_local_runtime stage=relay predicate=relay_source_world_write category=assertion_error
```

This is an example of the new format, **not a prediction or a confirmed cause**.

## Security and verification boundaries

The internal bridge, zero Docker-published ports, fixed IPv4 loopback listeners,
unprivileged credential/key-free workers, original container IDs, live network
and endpoint inspection, private per-connection leases, socket-inode checks,
pidfds, reverse stop order and mandatory SQL identity/ACL checks are unchanged.
There are no new sleeps, privileges, migrations, runtime connection options or
fallback targets. Production launchers and frozen cryptography are untouched.

Offline tests cover the old masking defect, preservation of the exact exception
object/predicate, only EADDRINUSE being expected, all three negative-probe
assertions, unexpected-success cleanup, retained partial-supervisor ownership,
safe outer cleanup, refusal preventing container removal, and constructor
ownership/permissions/account denials. Existing lifecycle, relay isolation,
byte-forwarding, lease-failure, credential/role and SQL boundary regressions
remain present. These mocks exercise control-flow/security decisions and are
not evidence of actual PostgreSQL connectivity or Linux process permissions.

| Live requirement | Current evidence |
|---|---|
| Fresh owned containers, image/labels/mount/internal-network validation | Passed in retrieved Run #4 |
| Relay readiness, socket ownership, host-to-internal-IP reachability | Not established by Run #4 |
| Actual PostgreSQL authentication through both relays | Not reached |
| DB owner/name/marker/PG18 and effective runtime ACL verification | Not reached |
| Bootstrap, migrations, voters, runtime_acl, authentication, issuance | Not reached |
| Real container/relay restart and negative SQL denials | Not reached |
| Outer owned-resource cleanup | Passed in Run #4; new failure handling has offline regression coverage |
| New patch's full Ubuntu CI gate | **NOT RUN** |
| Local VM/SSH deployment | **NOT RUN** |

Local availability inspection found Windows plus only Docker Desktop's managed
WSL distribution. No standalone approved Ubuntu environment was available.
No Docker daemon/container, local PostgreSQL or user database was accessed or
started; Docker Desktop's internal distribution was not repurposed for testing.

## Validation of this patch

Executed in this worktree using Python 3.11.9, Node 24.22.3/npm 11.19.1 and
the existing locked environments:

| Validation | Actual result |
|---|---|
| `python -m pytest tests/ crypto_interop/ -q -rs` | **1341 passed, 2 skipped**, 93.42s; existing Windows skips for Linux /proc listener identity and actual pidfd identity |
| New diagnostic/cleanup regressions | **35 passed** within the complete suite; no Docker/SQL/worker process launch |
| `npm --prefix frontend test` | **167 passed**, 12 test files |
| `npm --prefix frontend run build` | TypeScript and production build PASS |
| `npm --prefix crypto_interop run build` | PASS |
| `node --test crypto_interop/dist/pending_state.test.js` | **2 passed** |
| Authentication / Voting / Admin / Tally / Board browser suites | **7 / 7 / 4 / 2 / 3 passed** (23 total) |
| `pip check` and existing dependency verification command | PASS: rfc8785 0.1.4, psycopg/psycopg-binary 3.3.9, cryptography 50.0.2, FastAPI 0.162.4, Alembic 1.20.1, SQLAlchemy 2.1.8, Mako 1.4.3 |
| Both `npm ls --all --json` dependency trees | PASS; no dependency/lock modifications |
| Python / JSON / YAML parsing | PASS: **189 / 8 / 13** files |
| Bash `-n` | PASS: **86** workflow run bodies |
| Workflow trigger, Ubuntu runner, contents:read, action pins and forbidden unsafe options | PASS; workflow unchanged |
| Static Alembic graphs only | PASS: RA 15 revisions/head bf932d0f8702; Voting 6/head f8b31c2d970a; no migration execution environment or DB connection |
| Stdlib-only public preflight | OFFLINE_VALIDATED_NOT_DEPLOYED; execution_ready=false |
| Changed-source secret/artifact/whitespace checks and manual data-flow review | PASS |
| `git diff --check` | PASS |

The official public RFC vector used by crypto tests was checksum-verified
against the existing pin. Browser tests use their existing synthetic service
fixtures and Edge Chromium, not PostgreSQL or native CIRCL services. Existing
Vite optional Node-crypto and browser color-environment warnings are non-failing.
No snapshots, traces or secret-bearing artifacts were uploaded. Native Go is
unavailable on the local PATH; new native Go tests/build were **NOT RUN** locally.
Their successful old Run #4 execution is separate evidence, as stated above.

## Changed files

- [CI coordinator](../scripts/guarded_local_runtime_ci.py): strict probe/error preservation and partial supervisor ownership.
- [Relay supervisor](../deployment/local_runtime_relay.py): labels for unchanged setup and cleanup checks.
- [Policy](../deployment/local_demo_policy.py): fixed diagnostic allowlist additions.
- [Public plan](../deployment/evote-local-demo-plan.json): source_digest refresh only.
- [New diagnostic/cleanup regressions](../tests/test_guarded_runtime_relay_diagnostics.py).
- This review report.

The existing [workflow](../.github/workflows/guarded-local-runtime.yml) was
reviewed and needs no configuration change: Ubuntu 24.04 only, exact branch
push plus manual trigger, contents:read, pinned tools/Actions, locked installs,
native Go tests/build, full frontend/browser regressions, dedicated relay
accounts, fixed public-only sudo environment, no secrets/artifact uploads and
no continue-on-error. No existing regression gate is removed or bypassed.

## Next human-approved verification

After review, publish this patch through the normal human-controlled commit/push
process and run the existing guarded-local-runtime workflow on that new commit.
Rerunning only the old f30b15b commit will retain the old diagnostic defect.
Inspect the precise predicate before proposing any further runtime correction.
If a real permission or isolation guard fails, retain it and review the smallest
safe provisioning/ownership correction; do not waive it for a green workflow.

A full successful run must reach relay, bootstrap, migrations, voters,
runtime_acl, authentication, issuance, restart, denials and cleanup. This review
package does not claim the workflow is fixed end-to-end or ready for VM deployment.
Both existing stashes and HEAD are preserved. No commit, push, dispatch,
deployment, migration execution or live infrastructure mutation was performed.
