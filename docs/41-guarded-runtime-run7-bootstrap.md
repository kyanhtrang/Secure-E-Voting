# Guarded runtime Run #7: native readiness and bootstrap correction

## Published correction and scope

The exact six-file source-access patch was reviewed against
86c4a4388c0b2bfbcd5c85280d958d9615fd61d6. Local and remote HEAD matched,
the index was empty, there were no other changes, and both stashes matched.
The full diff and the [Run #6 report](40-guarded-runtime-run6-source-access.md)
were read. No implementation change was made before publication.

The six approved paths were staged explicitly and their Git blob hashes were
compared before and after commit hooks. Parent, branch and scope were checked.
Published commit: [a2750606c0e869634b7856dc2017d57eccc7570e](https://github.com/kyanhtrang/Secure-E-Voting/commit/a2750606c0e869634b7856dc2017d57eccc7570e),
`fix(ci): stage guarded relay worker sources outside runner home`.
Normal push only; remote SHA and ahead/behind 0/0 were verified. No rebase,
force push, merge, main change, stash mutation or deployment occurred.

Published inventory:

- [Hosted source snapshot](../deployment/hosted_relay_source.py)
- [Relay supervisor](../deployment/local_runtime_relay.py)
- [Policy/source inventory](../deployment/local_demo_policy.py)
- [Public plan](../deployment/evote-local-demo-plan.json)
- [Snapshot tests](../tests/test_hosted_relay_source.py)
- [Source-access review](40-guarded-runtime-run6-source-access.md)

## Security review

The snapshot copies exactly three public Python modules: relay worker, policy
and boundary. It copies no keys, credentials, configuration, logs, caches or
private state. Source binding is checked before and after reading the source;
staged content is hashed and verified. Root ownership, creation device/inode/type,
exact directory entries, link count, directory 0555/file 0444 modes and hashes
are mandatory. Symlinks, hard links, substitutions and modifications fail closed.
Creation is private until sealed. Cleanup removes only recorded owned entries,
non-recursively, after verified child shutdown; tampering refuses cleanup.

The worker UID receives no new group or privilege. Every ancestor of the fixed
/run staging parent must be root-owned, non-writable and traversable by other
UIDs. Sealed modes provide read/traversal to each dedicated worker. Both cwd
and entrypoint use the snapshot; -I -S -B imports the self-contained bundle.
All 15 worker conditions, listener/lease/pidfd/endpoint/network checks remain
unchanged. Original source guards remain mandatory. Local VM source selection
and production launchers are unchanged; -B suppresses bytecode caches.

Windows metadata-model tests are not Linux ownership evidence. The actual
Ubuntu run below separately demonstrates snapshot access by the dedicated UIDs.

## Fresh pre-publication validation

- Backend/crypto: **1411 passed, 2 existing Linux-only skips**, 27.84 seconds.
- Focused relay/source/bootstrap/diagnostic suites: **172 passed**.
- Frontend: **167 passed**. Synthetic browser suites: **23 passed** (7/7/4/2/3).
- Recovery: **2 passed**. Frontend TypeScript/production and crypto builds: PASS.
- Dependency pins/trees, unchanged locks, syntax, migration graphs, workflow
  policy, source-bound preflight, secret scan and git diff --check: PASS.
- Syntax: 192 Python, 8 JSON, 13 YAML, 86 workflow Bash bodies.
- Migration graphs only: RA 15 revisions/head bf932d0f8702; Voting 6/head f8b31c2d970a.
- Preflight: OFFLINE_VALIDATED_NOT_DEPLOYED; execution_ready=false.

## Actual Ubuntu evidence

[Run #7](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/48052191030),
[job 147428460941](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/48052191030/job/147428460941),
push, head_sha a2750606c0e869634b7856dc2017d57eccc7570e. API and checkout SHA
were verified. Final status: **completed / failure**. The entire job log was
retrieved (103306 characters / 1111 lines), without saving/uploading raw logs.

Hosted regression evidence: **1413 backend/crypto passed**, **167 frontend
passed**, **23 browser passed**, recovery passed, native Go signer tests/build,
locked dependency verification and both builds passed. These are this run's
results, not combined counts from separate branches.

Sanitized runtime checkpoints:

```text
11:44:12.9951261 PASS guarded_local_runtime checkpoint=container_image
11:44:13.0192851 PASS guarded_local_runtime checkpoint=container_network
11:44:14.7103137 PASS guarded_local_runtime checkpoint=container_ra_created
11:44:14.7495413 PASS guarded_local_runtime checkpoint=container_ra_secret
11:44:14.8480426 PASS guarded_local_runtime checkpoint=container_voting_created
11:44:14.8882883 PASS guarded_local_runtime checkpoint=container_voting_secret
11:44:15.0659701 PASS guarded_local_runtime checkpoint=container_ra_inspect
11:44:15.2470645 PASS guarded_local_runtime checkpoint=container_voting_inspect
11:44:15.2471241 PASS guarded_local_runtime checkpoint=containers
11:44:17.4624323 PASS guarded_local_runtime checkpoint=relay
11:45:15.6364169 PASS guarded_local_runtime checkpoint=cleanup
11:45:15.6364819 FAIL guarded_local_runtime stage=bootstrap category=assertion_error sqlstate=unavailable
```

The relay checkpoint is reached only after occupied-listener rollback, fresh
full startup, valid exact READY frames from both workers, and verification of
both process/listener/container/network identities. Snapshot verification and
the first private lease exchange are mandatory preconditions, not optional
mocked assertions. Controller TCP reachability to both inspected container
ports succeeded. There is no worker refusal, readiness EOF or stdout-reader
failure reported in this run. Cleanup completed after the bootstrap failure.

**SQL authentication through the relays, application database bootstrap,
migrations, runtime ACLs, voter authentication/issuance, restart and denial
checks have not passed this gate.** Relay readiness alone is not SQL readiness.

The original Run #6 interpreter/reader exception remains unavailable. Run #7
supports the source-access correction and proves native worker startup, but
does not retroactively prove the exact earlier runner-home mode or exception.

## Concrete bootstrap configuration defect

All six guarded psycopg connection sites supplied service=''. This is not a
service-discovery disable switch. Psycopg serializes it as a supplied empty
service name. PostgreSQL 18 [libpq source](https://github.com/postgres/postgres/blob/REL_18_STABLE/src/interfaces/libpq/fe-connect.c)
parseServiceInfo returns early only for a NULL/absent service, then otherwise
looks for a matching service definition. An empty service with no corresponding
definition fails before socket connection or SQL execution.

An offline experiment with actual **libpq 18.0.7** reproduced this distinction:
using only our own empty synthetic service/pass files and deliberately invalid
hostaddr/port, service='' failed service expansion; omitting it reached invalid
port validation. No valid endpoint, SQL, user credential file or local database
was used. [New regressions](../tests/test_guarded_libpq_options.py) retain this
real libpq check, rather than mocking its behavior to force success.

The hosted readiness loop catches OperationalError, retries up to 90 times and
then raises ReviewRefused(LIFECYCLE), explaining how a client-side configuration
failure can be reported as bootstrap/assertion_error with no SQLSTATE. The new
log does not expose that loop's original message or its exact failing assertion.
The empty-service defect is established by source and native libpq reproduction;
its role in Run #7 and successful SQL connectivity after correction still need
confirmation in the next approved Ubuntu run. No claim of SQL integration PASS
is made from the offline reproduction or timing.

## Local follow-up, NOT committed or pushed

Minimum correction: omit the erroneous service keyword at all six guarded
connection sites. Preserve explicit host/hostaddr/port/database/login/password,
passfile=/dev/null, timeouts, environment refusal, container transport guards,
SQL identity checks, role checks and ACL checks. No replacement service name,
service file, environment override, credential lookup, DSN fallback or new
privilege is introduced.

Existing runtime factories reject every PG* variable before boundary/connect;
CI require_ci likewise rejects PG*; operator setup checks the environment and
its VM/container boundary. With PGSERVICE absent and service omitted, libpq does
not select a service file. Explicit password/passfile handling is unchanged.
One original assertion requiring service='' is corrected to require service
absence; its boundary/ACL call counts, ambient-service refusal and all remaining
assertions stay intact. Nineteen new tests cover native option expansion,
all six connection sites, ten PG environment inputs, CI connection identities
and operator setup boundaries. Public plan source_digest is refreshed only.

Uncommitted file inventory:

- [Runtime connection factory](../deployment/local_runtime_database.py)
- [Hosted coordinator](../scripts/guarded_local_runtime_ci.py)
- [Guarded local controller](../scripts/local_demo_runtime.py)
- [Existing contract regression](../tests/test_guarded_local_runtime.py)
- [New libpq regressions](../tests/test_guarded_libpq_options.py)
- [Public plan](../deployment/evote-local-demo-plan.json)
- This report.

## Follow-up validation and remaining blockers

Fresh validation of the uncommitted bootstrap correction:

| Check | Actual result |
| --- | --- |
| Full backend/crypto | **1430 passed, 2 existing Linux-only skips**, 28.17 seconds |
| New libpq/security regressions alone | **19 passed**, 1.90 seconds; included above |
| Focused local-runtime/relay/snapshot/new-option suites | **172 passed, 2 existing skips** |
| Frontend unit/component/crypto | **167 passed** |
| Synthetic auth/voting/Admin/Tally/Board browsers | **23 passed** (7/7/4/2/3) |
| TypeScript recovery | **2 passed** |
| Frontend TypeScript/production + crypto builds | PASS; pre-existing blindrsa-ts crypto-externalization warning |
| Dependency pins, pip check, both npm trees, unchanged locks | PASS |
| Syntax | **193 Python, 8 JSON, 13 YAML, 86 Bash workflow bodies**, PASS |
| Migration graph only, no environment or migrations executed | RA 15/head bf932d0f8702; Voting 6/head f8b31c2d970a |
| Source-bound public-plan stdlib preflight | OFFLINE_VALIDATED_NOT_DEPLOYED; execution_ready=false |
| Secret scan, whitespace, git diff --check | PASS |

AST comparison proves the three connection-source files are unchanged except
removing the six empty service keyword arguments; comments do not affect that
comparison. Worker bytes/all 15 security conditions, relay supervision, SQL
statements, ACL validators, migrations, crypto, frontend, workflows and locks
remain unchanged. Only the source digest changes in the public plan.
Local tools: Python 3.11.9, Node 24.22.3, npm 11.19.1, libpq 18.0.7. Local Go
is unavailable; native signer PASS belongs to the published Ubuntu commit.

The follow-up has **NOT RUN in hosted CI**. Windows native libpq option parsing does not establish
Linux relay SQL transport, SCRAM authentication, migrations or ACL success.
No additional commit/push, local Docker/PostgreSQL, migrations, VM or SSH
operation is authorized or performed. Both original stashes are retained.

Next: human review and separate approval to publish the bootstrap correction.
Require a new full native run passing containers, relay, bootstrap, migrations,
voters, runtime_acl, authentication, issuance, restart, denials and cleanup.
No deployment readiness or full runtime success is claimed until that passes.
