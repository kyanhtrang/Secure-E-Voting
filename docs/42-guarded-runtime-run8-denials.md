# Guarded runtime Run #8: SQL success and denial-contract correction

## Reviewed publication

Reviewed the complete seven-file diff and new-file contents against
[a2750606c0e869634b7856dc2017d57eccc7570e](https://github.com/kyanhtrang/Secure-E-Voting/commit/a2750606c0e869634b7856dc2017d57eccc7570e).
Local/freshly fetched remote HEAD matched, the index was empty, only the seven
approved paths changed, and both stashes matched their original object IDs.

AST comparison proved exactly six empty service keyword removals with all other
connection options and executable source unchanged in the three connection
files. Existing PG environment refusal, explicit destinations/password/passfile,
SQL identity and ACL checks, relay leases/ownership/pidfds, all 15 worker checks,
production launchers, migrations, frozen crypto, workflows and locks remained
unchanged. Operator setup and runtime factories check safe_environment before
connecting. Hosted raw connections require_ci; the direct negative connection
also verifies its relay, whose hosted collection requires_ci and rejects PG*.
The local maintenance paths verify the local relay/VM environment. No service,
password-file, DSN, Unix-socket or alternate-host fallback was added. Only the
source digest changed in the public plan; its stdlib preflight passed.

Exactly these seven reviewed blobs were staged, verified after hooks, committed
once and normally pushed to feat/guarded-local-runtime:

- [Runtime database adapter](../deployment/local_runtime_database.py)
- [Hosted coordinator](../scripts/guarded_local_runtime_ci.py)
- [Guarded local controller](../scripts/local_demo_runtime.py)
- [Existing guard regression](../tests/test_guarded_local_runtime.py)
- [New libpq regression suite](../tests/test_guarded_libpq_options.py)
- [Public plan](../deployment/evote-local-demo-plan.json)
- [Run #7 review](41-guarded-runtime-run7-bootstrap.md)

Commit: [e6b7cef74b8e684e3ceef41028075b9774e75ccc](https://github.com/kyanhtrang/Secure-E-Voting/commit/e6b7cef74b8e684e3ceef41028075b9774e75ccc),
`fix(runtime): remove invalid libpq empty service options`.
Remote SHA and ahead/behind 0/0 verified. No hook changes, rebase, force push,
merge, main mutation, local database operation, Docker operation or VM/SSH
operation occurred. Both original stashes remain intact:
d4d79769d4f68eb128615b79f153a7566cee262f and
57b9513cc659655d32866c4caec1189c1b125b3e.

Fresh pre-publication results: **1430 backend/crypto passed, 2 existing Linux-only
skips** (29.99s); **19 new libpq tests passed** (2.03s); focused local-runtime
suites **172 passed, 2 existing skips**; **167 frontend, 23 browser, 2 recovery
passed**. Builds, dependencies/locks, syntax (193 Python, 8 JSON, 13 YAML, 86
workflow Bash bodies), migration graphs, preflight, secrets and diff checks
passed. No local parsing/model test was treated as PostgreSQL connectivity.

## Actual hosted run

[Ubuntu Run #8](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/48056245579),
[job 147442382564](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/48056245579/job/147442382564).
Push event, head_sha exactly e6b7cef74b8e684e3ceef41028075b9774e75ccc;
API and checkout SHA verified. Final outcome: **FAILURE**. The complete job log
was retrieved: 104098 characters / 1120 lines. Raw logs are not saved/uploaded.

This run passed **1432 backend/crypto tests**, **167 frontend tests**, **23
synthetic browser tests**, recovery, dependency checks, native Go CIRCL tests
and build, and TypeScript/production builds. The two extra Python tests compared
with Windows are the existing native Linux listener/pidfd tests.

Sanitized runtime checkpoints (UTC, 2026-12-08):

```text
12:09:10.8682286 PASS guarded_local_runtime checkpoint=container_image
12:09:10.8918300 PASS guarded_local_runtime checkpoint=container_network
12:09:11.8342820 PASS guarded_local_runtime checkpoint=container_ra_created
12:09:11.8764525 PASS guarded_local_runtime checkpoint=container_ra_secret
12:09:11.9882075 PASS guarded_local_runtime checkpoint=container_voting_created
12:09:12.0286072 PASS guarded_local_runtime checkpoint=container_voting_secret
12:09:12.2253500 PASS guarded_local_runtime checkpoint=container_ra_inspect
12:09:12.3989810 PASS guarded_local_runtime checkpoint=container_voting_inspect
12:09:12.3990815 PASS guarded_local_runtime checkpoint=containers
12:09:14.8337648 PASS guarded_local_runtime checkpoint=relay
12:09:17.0081439 PASS guarded_local_runtime checkpoint=bootstrap
12:09:18.6102340 PASS guarded_local_runtime checkpoint=migrations
12:09:20.3889742 PASS guarded_local_runtime checkpoint=voters
12:09:23.6630463 PASS guarded_local_runtime checkpoint=runtime_acl
12:09:31.7381765 PASS guarded_local_runtime checkpoint=authentication
12:09:41.6341211 PASS guarded_local_runtime checkpoint=issuance
12:09:45.5838607 PASS guarded_local_runtime checkpoint=restart
12:09:46.1911218 PASS guarded_local_runtime checkpoint=cleanup
12:09:46.1911944 FAIL guarded_local_runtime stage=denials category=assertion_error sqlstate=unavailable
```

| Requested verification | Actual result and boundary |
| --- | --- |
| Container creation/validation | PASS; exact owned identities, pinned image/internal network, mounts and no published DB ports |
| Sealed source verification | PASS as mandatory startup/lease precondition; no separate printed checkpoint |
| Both workers / READY / listeners | PASS; initial partial-start rollback then full RA/Voting readiness and ownership checks |
| PostgreSQL through both relays | PASS; real SQL connections and identity queries, no direct-IP SQL bypass |
| Bootstrap of both databases | PASS; fresh generated identities, ownership/markers, host SCRAM and restricted roles |
| Schema/migrations | PASS; actual RA 15-revision and Voting 6-revision reviewed chains |
| Database identity/ownership | PASS; setup and runtime queries check name/login/current user/owner/marker/PG18 |
| Runtime role/ACL verification | PASS for all configured runtime logins; exact RPC sets, flags, membership, relation privileges, definer metadata/search_path and PUBLIC restrictions |
| Two voters/authentication | PASS; distinct sessions/identities, cross-substitution and third identity refusal, database TTL/expiry |
| Credential issuance | PASS; real TS Prepare/Blind, native CIRCL signing, Finalize/Python verification, concurrent exact retry and durable recovery |
| Anonymous Voting / ballot persistence | **NOT EXERCISED by this adapter gate**; Voting SQL roles/migrations are covered, but this coordinator does not submit an anonymous ballot or verify receipts |
| Restart/state recovery | PASS; actual RA DB restart with preserved volume, stale endpoint refusal, fresh relay, verified worker crash/restart, two durable issuance/reservation records and response recovery |
| Negative authorization phase | **FAILED** at denials; subsequent direct SQL denial/logout assertions not completed |
| Owned resource cleanup | PASS; workers/source snapshot stopped/removed before CI-owned containers/volumes/network, exact ownership checks retained |

The empty-service correction now has real Ubuntu evidence: bootstrap and
restricted runtime SQL/ACL checks passed with no other connection-source changes.
It resolves the previous observed bootstrap blocker in this run. This is not
full workflow success or deployment authorization. Prior Run #6's original
interpreter exception was not recovered. Historical Voting/full-election gates
are separate evidence and are not substituted for missing checks here.

## New failure: connection SQLSTATE assumption

The first denial probe connects with the other cluster's generated password,
then requires error.sqlstate in {28P01,28000}. The next wrong-database probe
similarly requires 3D000. These are connection-startup errors, not SQL query
errors. The pinned psycopg 3.3.9 driver raises generic OperationalError after
failed polling, retaining a FinishedPGconn but no PGresult/SQLSTATE. Thus the
first wrong-password exception cannot satisfy the original SQLSTATE assertion.
The adjacent wrong-database assertion has the same deterministic defect.

Evidence: installed driver source and both official pinned implementations:
[Python](https://github.com/psycopg/psycopg/blob/3.3.9/psycopg/psycopg/generators.py),
[Cython](https://github.com/psycopg/psycopg/blob/3.3.9/psycopg_c/psycopg_c/_psycopg/generators.pyx).
A regression executes the installed Python polling/error-construction path with
a failed-poll double and proves SQLSTATE=None with retained failed-connection
metadata. This tests actual driver semantics without connecting to PostgreSQL;
it does not claim a new real authentication integration PASS.

Hosted failure occurs immediately after restart at the first negative-connection
phase and is consistent with this source-proven assertion defect. The log does
not reveal the original connection error or failing source line; no raw message
or traceback is inferred to have been captured. There is no evidence here of
a newly overprivileged database role, worker refusal, transport EOF, migration
failure or failed SQL-ACL validation. Direct SQL denial assertions still require
native verification after correcting the earlier blocker.

## Minimal local correction, NOT published

The CI-only verify_connection_denial helper replaces only the two erroneous
handshake SQLSTATE assertions. It requires all of:

- Exactly generic OperationalError, no SQLSTATE, and a retained connection.
- BAD connection status, UNKNOWN transaction status and used_password=true.
- Exact loopback host/hostaddr, fixed relay port, generated expected database
  and fixed migrator identity for this already-verified owned cluster.
- Bytes of at most 2048 length, exactly equal to the expected single English
  libpq/PG FATAL denial for wrong password or missing database. No wildcard,
  arbitrary substring, generic exception or SQLSTATE=None-only acceptance.

No raw message is printed or serialized. Timeouts, refused sockets, absent
service definitions, wrong endpoint/user/database/status, missing metadata,
unexpected severity/reason/prefix/extra lines, arbitrary errors and query errors
fail closed. Successful connections still explicitly fail the negative test.
All existing InsufficientPrivilege/42501 direct SQL checks remain unchanged.
No SQL, role, grant, runtime factory, launcher, network or crypto change is made.
Future driver/locale/message changes will fail closed and require review.

Uncommitted follow-up inventory:

- [Hosted coordinator](../scripts/guarded_local_runtime_ci.py): strict handshake-denial recognizer and two call sites.
- [Regression suite](../tests/test_guarded_connection_denials.py): 34 tests, including real installed-driver error construction with a failed-poll double.
- [Public plan](../deployment/evote-local-demo-plan.json): source_digest only.
- This report.

## Follow-up validation

Fresh validation of the uncommitted follow-up:

| Check | Actual result |
| --- | --- |
| Complete backend/crypto | **1464 passed, 2 existing Linux-only skips**, 30.74 seconds |
| Focused denial/libpq/bootstrap/diagnostic/relay regressions | **210 passed**, including all 34 new tests |
| Frontend component/unit/crypto | **167 passed** |
| Synthetic auth/voting/Admin/Tally/Board browsers | **23 passed** (7/7/4/2/3) |
| TypeScript recovery | **2 passed** |
| Frontend TypeScript/production + crypto build | PASS; pre-existing blindrsa-ts externalization warning |
| pip check / exact backend pins / both npm dependency trees | PASS; dependency locks unchanged |
| Syntax | **194 Python, 8 JSON, 13 YAML, 86 workflow Bash bodies**, PASS |
| Migration graphs, no migration environment executed | RA 15/head bf932d0f8702; Voting 6/head f8b31c2d970a |
| Source-bound stdlib preflight | OFFLINE_VALIDATED_NOT_DEPLOYED; execution_ready=false |
| Secret/whitespace/conflict/artifact scans and git diff --check | PASS |

AST comparison proves the coordinator changes only by adding the recognizer and
replacing the two connection-denial SQLSTATE assertions. All other statements,
connection parameters, authorization/SQL guards and cleanup behavior are unchanged.
The worker remains byte-identical with all 15 require conditions. Runtime
factories, controller, SQL/ACL code, migrations, crypto, frontend and workflows
are unchanged. Public plan changes only its source digest.

The follow-up has **NOT RUN in Ubuntu CI**, is **NOT committed/pushed**, and does
not authorize another push.
No local Docker/PostgreSQL, user database, applied migration, VM/SSH, production
key, stash or worktree was touched.

Next: human review and separate publication approval for the four-file follow-up,
then a fresh complete native run. Require denials and cleanup as well as every
preceding stage before full runtime CI success. The real anonymous Voting
journey remains in its separate E2E gate; add explicit owned-profile ballot
coverage only as separately reviewed work. VM identity/SSH/storage/network
attestation and deployment approval remain independent prerequisites.
