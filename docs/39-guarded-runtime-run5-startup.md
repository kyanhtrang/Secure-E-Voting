# Guarded runtime Run #5: approved publication and worker startup evidence

## Authorized commit and remote verification

The exact six-file reviewed diagnostic patch was committed and pushed as:

`3e26ec4ba40c1b17678c22b38b90dc41106802ec`

Subject: `fix(ci): preserve guarded relay initialization failures`.

Before staging, local HEAD and the fetched remote branch both matched
f30b15b9bc84c6f2dcceee41654c97c7e13ae4ad (ahead/behind 0/0). The index was empty;
exactly six reviewed paths were changed. Their staged Git blob IDs were checked
against the inspected file contents and checked again after committing. The
commit has exactly one parent, f30b15b, and no hook changed the reviewed files.
The 35 diagnostic regressions were rerun: **35 passed in 1.48s**. Source binding,
secret/whitespace checks and preservation of the original security assertions
passed. No amend, force push, merge, rebase or main-branch change was performed.

The remote branch was verified at the new SHA. Both stash hashes remain:

- d4d79769d4f68eb128615b79f153a7566cee262f
- 57b9513cc659655d32866c4caec1189c1b125b3e

## Actual hosted result

- [Commit](https://github.com/kyanhtrang/Secure-E-Voting/commit/3e26ec4ba40c1b17678c22b38b90dc41106802ec)
- [Run #5](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/47523659249)
- [guarded-local-runtime job](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/47523659249/job/145685252060)
- Trigger: push; attempt 1; head_branch: feat/guarded-local-runtime.
- The run API's head_sha and head_commit were verified against the new SHA.
- The checkout log also prints that exact full SHA.
- Final status: **completed / failure**.

The complete job log was retrieved through the authenticated GitHub connector:
102,861 characters / 1,109 lines, including the full 34-line failing step and
preceding diagnostics. Only sanitized checkpoints are reproduced here:

```text
13:14:14.4160073 PASS guarded_local_runtime checkpoint=container_image
13:14:14.4453588 PASS guarded_local_runtime checkpoint=container_network
13:14:14.7612987 PASS guarded_local_runtime checkpoint=container_ra_created
13:14:14.8284568 PASS guarded_local_runtime checkpoint=container_ra_secret
13:14:14.9722897 PASS guarded_local_runtime checkpoint=container_voting_created
13:14:15.0229049 PASS guarded_local_runtime checkpoint=container_voting_secret
13:14:15.3955836 PASS guarded_local_runtime checkpoint=container_ra_inspect
13:14:15.6195833 PASS guarded_local_runtime checkpoint=container_voting_inspect
13:14:15.6197164 PASS guarded_local_runtime checkpoint=containers
13:14:17.2319409 PASS guarded_local_runtime checkpoint=cleanup
13:14:17.2320187 FAIL guarded_local_runtime stage=relay predicate=relay_startup category=assertion_error
```

Hosted regressions on this commit passed **1343 backend/crypto tests** (including
the two Linux identity tests skipped on Windows), native Go 1.25.14 signer tests
and build, frontend/component/build/browser checks, and relay-account setup.
Those passes do not make the failed real relay/SQL gate a PASS.

## What the evidence establishes

The first diagnostic correction worked: the failure retained relay_startup
instead of being replaced with unavailable. Construction, account/source/binary
guards and outer container validation did not report a failure. The failure is
inside the start_one() startup context, which still grouped process launch,
pidfd creation, initial UID/boot observation, journal I/O, descriptor transfer,
config delivery and the READY handshake under one label.

**The original exception class/message and exact runtime cause are still not
available.** assertion_error is the formatter's category for any non-psycopg
exception, not proof of a Python AssertionError. Worker stderr is deliberately
discarded, and the published worker catches bootstrap exceptions with only a
generic REFUSED message. The complete log contains no worker/bootstrap text.
The approximately 1.6-second logged interval does not show the 30-second READY
timeout; it still cannot distinguish a launch/observation error from immediate
worker refusal or EOF.

Socket-binding, endpoint/network, identity and cleanup errors already have
their own labels, but no successful relay checkpoint or SQL bootstrap exists.
PostgreSQL authentication, application DB ownership/marker checks, migrations,
runtime ACLs, voter sessions, issuance and restart remain **NOT REACHED** in this
run. It would be incorrect to blame PostgreSQL permissions or relax networking
on this evidence. No live Linux reproduction was performed locally.

## Local-only follow-up

No speculative permissions, networking, account or database correction is made.
A second **diagnostic-only**, uncommitted and unpushed patch addresses the
confirmed remaining observability gap:

1. Give parent spawn, pidfd, UID/boot observation, descriptor transfer, config
   pipe, READY timeout, EOF and invalid-frame checks individual fixed predicates.
2. A worker that can execute emits a bounded ASCII refusal control frame:
   `REFUSED relay <fixed predicate> <fixed category>`. This uses the existing
   private stdout pipe, not a public endpoint. Only allowlisted words are sent.
3. Distinguish worker import, environment, Docker-access denial, config,
   endpoint, boot, inherited listener, parent-credential, initial lease and
   server checks without changing their conditions. Failures before worker code
   can run remain a distinct parent READY-EOF failure.
4. Require exact framing, ASCII, a maximum of 65 bytes and fixed predicate and
   category sets in the controller. Every refusal remains failure; only the
   exact existing READY newline succeeds. Unknown/oversized output is never
   echoed. The parent logs worker_category only when it is allowlisted.
5. Keep raw stderr suppressed and retain every process, listener, lease,
   network, container, SQL identity and ACL check. No destinations, credentials,
   keys, raw OS messages, IDs, paths, SQL or payloads are printed.
6. Start the bounded stdout reader before config delivery. Source inspection
   shows that an early worker refusal can otherwise race a broken stdin pipe.
   On a config-write OSError, collect at most one bounded refusal for at most one
   second. A recognized refusal preserves that worker failure; READY, malformed,
   missing or unknown output preserves the original config-write error. This is
   error-diagnostic collection, never a readiness sleep or successful retry.

An AST comparison confirms that all **15 worker require() expressions are
unchanged**. Every RelaySupervisor method except the instrumented start_one()
is AST-identical to published HEAD. Existing SQL adapters, container/network
validation, lifecycle helpers, production code, migrations, crypto, locks and
workflow files remain unchanged in this follow-up.

For example, the next approved run could report
`predicate=relay_worker_parent worker_category=policy_error`,
`predicate=relay_config_pipe`, or `predicate=relay_ready_eof`. These examples
describe the diagnostic contract, not the observed root cause.

Local-only changed files, relative to the published commit:

- [Policy](../deployment/local_demo_policy.py): fixed bootstrap predicates/categories.
- [Parent supervisor](../deployment/local_runtime_relay.py): startup labels and strict control-frame decoder.
- [Worker](../deployment/local_runtime_relay_worker.py): fixed bootstrap refusal frames with unchanged guards.
- [CI formatter](../scripts/guarded_local_runtime_ci.py): allowlisted optional worker_category.
- [Public plan](../deployment/evote-local-demo-plan.json): source_digest refresh only.
- [New bootstrap regressions](../tests/test_guarded_runtime_relay_bootstrap.py).
- This report.

## Local validation and remaining approval

Executed for the local-only follow-up on this checkout:

| Check | Actual result |
|---|---|
| Complete backend/crypto pytest | **1396 passed, 2 skipped**, 23.87s; existing Windows skips for Linux /proc listener and pidfd identity |
| New bootstrap/frame tests | **55 passed** within the full suite |
| Focused bootstrap + prior diagnostics + prior relay tests | **157 passed**, 2.65s |
| Frontend component/crypto tests | **167 passed**, 12 files |
| Authentication / Voting / Admin / Tally / Board browsers | **7 / 7 / 4 / 2 / 3 passed**, using existing synthetic services and Edge Chromium |
| TypeScript recovery | **2 passed** |
| Frontend TypeScript/production build and crypto TypeScript build | PASS |
| Python dependency check and exact backend dependency verification | PASS |
| Both npm dependency trees | PASS; locks unchanged |
| Python/JSON/YAML syntax; Bash `-n` | PASS: **190 / 8 / 13 files; 86 workflow run bodies** |
| Static migration graph | PASS: RA 15/head bf932d0f8702; Voting 6/head f8b31c2d970a; no DB connection |
| Source-bound public preflight | OFFLINE_VALIDATED_NOT_DEPLOYED; mode=review-only, execution_ready=false |
| Changed-source secret/artifact/whitespace and final ownership checks | PASS |
| `git diff --check` | PASS |

The first focused run found a Windows-only test-fixture assumption about AF_UNIX;
the fixture now explicitly emulates the Linux constant. Production code remains
Linux-only. No deployment private keys or local PostgreSQL/Docker resources were
used. The public RFC vector was verified against its existing SHA-256 pin. Local
Go is unavailable; the successful native Go evidence above belongs to published
Run #5, not to this unpushed patch. The follow-up's real Ubuntu execution is
**NOT RUN**; offline tests do not establish real worker or SQL readiness.

No further commit or push is authorized or performed. The next step is human
review of this local-only diagnostic patch and separate approval to publish it
for another owned Ubuntu run. Its hosted verification is **NOT RUN**.

The underlying relay defect is **not claimed fixed**. Its exact cause still
requires new hosted evidence. Root/runner trust, Linux filesystem and process
behavior, loopback-to-internal-IP reachability, real SQL authorization and restart
remain relevant verification boundaries. No broad binding, Docker-published
ports, role/ACL relaxation, VM/SSH deployment, production-key access or local
PostgreSQL operation was introduced. Both stashes remain intact.
