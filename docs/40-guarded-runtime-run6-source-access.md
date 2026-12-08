# Guarded runtime Run #6: published diagnostics and source-access correction

## Publication review

The seven-file diagnostic patch was reviewed in full against
3e26ec4ba40c1b17678c22b38b90dc41106802ec. Local HEAD, fetched remote HEAD and the
expected base matched; the index was empty and both stash object hashes matched.
All 15 worker require() expressions were AST-identical. Non-startup supervisor
methods, process privileges, cleanup handler, SQL/ACL adapters, endpoint/network
checks, migration history, frozen crypto, locks and workflow remained unchanged.
The fixed ASCII refusal protocol, 65-byte limit, exact READY framing, early
reader and broken-pipe refusal preservation passed review and regression.

Fresh pre-publication validation: **1396 backend/crypto passed, 2 existing
Windows/Linux skips; 167 frontend passed; 23 browser passed; 2 recovery passed**.
Builds, dependency/lock checks, syntax, migration graphs, source binding, secret
scan and git diff --check passed. No Linux runtime PASS was inferred locally.

Exactly the seven approved Git blobs were staged, verified after hooks and
committed once with the requested subject. No other changes were published:

- [Policy](../deployment/local_demo_policy.py)
- [Relay supervisor](../deployment/local_runtime_relay.py)
- [Worker](../deployment/local_runtime_relay_worker.py)
- [CI coordinator](../scripts/guarded_local_runtime_ci.py)
- [Public plan](../deployment/evote-local-demo-plan.json)
- [Bootstrap regressions](../tests/test_guarded_runtime_relay_bootstrap.py)
- [Run #5 review](39-guarded-runtime-run5-startup.md)

Published commit:
[86c4a4388c0b2bfbcd5c85280d958d9615fd61d6](https://github.com/kyanhtrang/Secure-E-Voting/commit/86c4a4388c0b2bfbcd5c85280d958d9615fd61d6),
`fix(ci): expose guarded relay worker startup refusals`.
The remote branch was verified at this SHA with ahead/behind 0/0. No amend,
force push, rebase, merge or main change occurred. Both stashes are retained:
d4d79769d4f68eb128615b79f153a7566cee262f and
57b9513cc659655d32866c4caec1189c1b125b3e.

## Actual Ubuntu evidence

[Run #6](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/47527338362),
[job 145696695169](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/47527338362/job/145696695169),
push attempt 1, head_sha exactly 86c4a4388c0b2bfbcd5c85280d958d9615fd61d6.
The API and checkout log were checked. Result: **completed / failure**.

The complete job log was retrieved: **103286 characters / 1112 lines**. Only
sanitized checkpoints are reproduced here; raw logs are not saved or uploaded.

```text
13:55:26.9100141 PASS guarded_local_runtime checkpoint=container_image
13:55:26.9565036 PASS guarded_local_runtime checkpoint=container_network
13:55:27.6591003 PASS guarded_local_runtime checkpoint=container_ra_created
13:55:27.7215865 PASS guarded_local_runtime checkpoint=container_ra_secret
13:55:27.8828709 PASS guarded_local_runtime checkpoint=container_voting_created
13:55:27.9525964 PASS guarded_local_runtime checkpoint=container_voting_secret
13:55:28.2026794 PASS guarded_local_runtime checkpoint=container_ra_inspect
13:55:28.4446839 PASS guarded_local_runtime checkpoint=container_voting_inspect
13:55:28.4447372 PASS guarded_local_runtime checkpoint=containers
13:55:30.0226058 PASS guarded_local_runtime checkpoint=cleanup
13:55:30.0227024 FAIL guarded_local_runtime stage=relay predicate=relay_ready_eof category=assertion_error
```

No worker_category is present. No valid refusal frame was received. Source
tracing identifies the parent error precisely: accept_ready() received empty
bytes and raised ReviewRefused(LIFECYCLE) inside relay_ready_eof. The stdout
reader also maps a read exception to empty bytes, so the code does not prove
which interpreter/worker failure caused that result. Launch, pidfd creation,
initial process observation and config delivery precede this point. Execution
of the worker body is **not established** merely because the interpreter process
was launched. This is a parent handshake failure, not a received worker refusal.

There was no successful relay checkpoint. Real relay SQL authentication,
bootstrap, migrations, owner/name/marker verification, runtime ACLs, voter
authentication/issuance and restart were **NOT REACHED** in this run. Successful
outer cleanup and earlier regression/native signer steps do not change that.

## Source-access finding: evidence versus inference

The root controller checked source ownership/writability but launched an
unrelated UID from the runner checkout. Those checks do not prove that UID can
traverse every ancestor and read the worker entry file. The official
[unprivileged runner example](https://github.com/openai/codex-action/blob/main/examples/unprivileged-user.yml)
documents /home/runner as mode 0750. With that layout, a dedicated worker UID
and deliberately empty supplementary groups cannot traverse the runner home,
even while its root controller can inspect and hash the files. Python can then
exit before worker refusal handling executes, consistent with the observed EOF.

**Run #6 did not record the actual directory modes or original interpreter
stderr. Therefore the runner-home barrier is an evidence-supported inference,
not an observed PermissionError or a confirmed sole root cause.** Other
pre-bootstrap failures or a stdout read error are not ruled out. The local
correction below removes that documented deployment assumption without granting
runner-home access. Its effectiveness still needs the next approved Ubuntu run.

## Local corrective implementation — not published

The hosted controller stages only these reviewed public files under a fresh
root-owned /run/evote-relay-code-<profile>-<nonce>/deployment directory:

- local_runtime_relay_worker.py
- local_demo_policy.py
- local_runtime_boundary.py

Source binding is verified before and after reading them. No keys, credentials,
configuration, logs, runtime state, dependencies, cache or personal home files
are copied. No runner group membership, home ACL, sudo capability, Docker
permission, database grant or source permission is widened.

Directories are sealed 0555 and files 0444. Original source checks remain
mandatory. Parent/root directory ownership, device/inode/type, no symlinks or
hard links, exact contents and SHA-256 hashes are verified. Both worker path and
cwd use the sealed source snapshot; -B prevents bytecode-cache writes. The
worker still uses the verified system interpreter, -I -S, dedicated UID/GID,
empty supplementary groups, private pipes, fixed inherited listener and lease.
Each collection verifies the snapshot before the original live container/network
checks. There is no alternate network/database target or runtime fallback.

Snapshots are CI-only and never adopted by name. Cleanup occurs only after all
owned workers stop successfully. Only exact created file identities are removed,
without recursive deletion. Unknown entries, changed ownership/inodes, hard
links, writable sealed files or hash changes refuse use/cleanup. Partial-copy
cleanup is limited to recorded created identities. Local VM factories do not
stage CI sources; production launchers remain unchanged. The public plan changes
only source_digest to bind the new helper and revised supervisor.

Uncommitted correction inventory:

- [Hosted public-source adapter — new](../deployment/hosted_relay_source.py)
- [Supervisor](../deployment/local_runtime_relay.py)
- [Policy/source fingerprint](../deployment/local_demo_policy.py)
- [Public plan](../deployment/evote-local-demo-plan.json)
- [Snapshot regression tests — new](../tests/test_hosted_relay_source.py)
- This report.

## Validation and remaining blockers

Fresh local validation of the six-file correction:

| Check | Actual result |
| --- | --- |
| Complete backend/crypto: `python -m pytest tests/ crypto_interop/ -q -rs` | **1411 passed, 2 existing Linux-only skips**, 89.29 seconds |
| Focused snapshot / relay / diagnostic / bootstrap suites | **172 passed**, including 15 new snapshot tests |
| Frontend: `npm --prefix frontend test` | **167 passed** |
| Browser authentication / voting / Admin / Tally / Board suites | **23 passed** (7 / 7 / 4 / 2 / 3), synthetic services |
| Frontend TypeScript + production build; crypto TypeScript build | PASS |
| `node --test crypto_interop/dist/pending_state.test.js` | **2 passed** |
| `pip check`; locked dependency verification; both npm dependency trees | PASS; no manifest/lock changes |
| Syntax | **192 Python, 8 JSON, 13 YAML, 86 workflow Bash bodies**, PASS |
| Static migration graphs, no environment execution | RA: 15 revisions, head bf932d0f8702; Voting: 6 revisions, head f8b31c2d970a |
| Workflow branch trigger, Ubuntu, pinned actions, least permissions | PASS; workflows unchanged |
| Source-bound stdlib-only public-plan preflight | OFFLINE_VALIDATED_NOT_DEPLOYED, execution_ready=false |
| All 15 worker require() expressions and complete worker source | Unchanged |
| Protected SQL/ACL/network/process, migrations, crypto and frontend sources | Unchanged |
| Changed-source secret scan; whitespace / `git diff --check` | PASS |

Tools: Python 3.11.9, Node 24.22.3, npm 11.19.1. The first frontend invocation
used system Python and failed two cross-language tests due to missing rfc8785;
using EVOTE_TEST_PYTHON with the existing project virtual environment passed
all 167 tests. No source/test assertion was changed for that environment error.
The build retains the pre-existing blindrsa-ts browser crypto-externalization
warning. Local Go, native Linux ownership/pidfd tests and actual relay/PostgreSQL
execution were NOT RUN. No dependencies were installed or downgraded.

Snapshot permission tests model Linux metadata on Windows; they are not native
Linux ownership attestation. The isolated Python import test runs with no FD arguments
and must refuse via the unchanged environment guard before any Docker/socket
operation. It proves a self-contained public module bundle, not relay readiness.

The source-access correction has **NOT RUN in hosted CI** and is **not committed
or pushed**. The published diagnostic run is a verified failure. No VM/SSH or
local Docker/PostgreSQL operation occurred. Native Go validation belongs to the
published hosted run; Go remains unavailable locally.

Next: review this concrete source-staging correction and separately authorize
publication. Require the complete containers → relay → bootstrap → migrations →
voters → runtime_acl → authentication → issuance → restart → denials → cleanup
sequence. Do not claim the relay defect fixed or the local demo deployable until
that real gate passes. If EOF persists despite readable sealed sources, investigate
the remaining pre-bootstrap/reader possibilities using the already-published
bounded failure protocol; do not weaken identity, network or SQL controls.
