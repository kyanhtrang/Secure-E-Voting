# Guarded full-election composition: human review

Implemented locally on `feat/guarded-local-runtime`, based on
`fb0f197570f0d2920686a9e2067a69d5af7688d6`. No commit, push, dispatch,
Docker/PostgreSQL execution or VM deployment was performed for this change.
The new hosted integration is **NOT RUN**.

## Evidence and composition differences

The GitHub API confirmed both existing runs completed successfully on that SHA:
[guarded runtime](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/48070095889)
and [legacy full election](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/48072265798).
They remain separate evidence. Neither proves this new guarded full election.

| Boundary | Legacy complete election | New guarded composition |
|---|---|---|
| PostgreSQL access | Loopback Docker-published ports, legacy disposable target/marker | Internal bridge, zero Docker-published ports, fixed supervised loopback relays |
| Resource identity | Legacy disposable profile | Generated local-profile names, owners, independent markers and exact owned container/network identities |
| Runtime SQL | Legacy restricted factories | Existing guarded factory checks live boundary, PostgreSQL 18, database identity and effective role ACL on every connection |
| Service startup | Existing private-config child processes | Distinct unprivileged service UIDs, root-owned public execution closure, private config and role-scoped boundary channels |
| Election verification | Real Admin, two browsers, CIRCL, Tally, publication, Board | Reuses the same service implementations, browser driver and verification helpers |
| Expected key metadata | Legacy test key IDs | Exact `key_ids(plan)` bindings; legacy verification defaults retained |
| Evidence transfer | Shared private coordinator directory | Private Tally evidence and existing root-owned read-only Publisher mirror |

## Dependency and trust map

```mermaid
flowchart TD
  Controller[Trusted hosted controller] --> Resources[Existing guarded resource provisioning]
  Resources --> Internal[Owned internal PostgreSQL containers]
  Controller --> Relays[Unprivileged supervised relay workers]
  Relays --> Internal
  Apps[Separate Admin / RA A / RA B / Voting / Tally / Publisher / Board processes] --> Lease[Private role-scoped boundary channels]
  Lease --> Controller
  Apps --> Relays
  Browser[Existing Chromium journey through Vite] --> Apps
  Tally[Private Tally evidence] --> Mirror[Controlled read-only Publisher mirror]
  Mirror --> Apps
  Apps --> Verifier[Existing independent public verifier and trust pins]
```

The controller is trusted setup code and holds generated fixture credentials and
test keys. Application packages contain only their reviewed role passwords,
private keys and verifier subset. Setup/superuser/migrator credentials are never
sent to application processes. Relay workers receive no database credentials or
keys. All 15 existing relay worker conditions and SQL ACL checks are unchanged.

RA uses only its authentication/issuance roles. Voting uses only its ballot role.
Admin has its existing Voting administration and RA publication roles. Tally,
Publisher and Board retain their separate restricted roles. No new roles,
grants, migrations, protocol fields or cryptographic implementations are added.

## Implementation and lifecycle

The existing guarded coordinator accepts an optional trusted Python callback
only after containers, relays, bootstrap, migrations, two-voter setup and all
runtime ACL preflights succeed. Its ordinary command-line path is unchanged.
The callback cannot select arbitrary target databases or connection strings.

The hosted application adapter copies only source-bound public inputs, tracked
Python modules, the pinned Python execution/dependency closure and native signer
into an exclusively created root-owned directory under `/opt`. It excludes Git
metadata, user homes, credentials, configuration, recovery state and evidence.
Symlinks, source hard links, inode changes, unexpected entries and changed
content refuse validation. Directories are 0555; data/code files 0444 and approved
executables 0555. The executable filesystem must permit execution. This is
separate from the unchanged three-module relay source snapshot under `/run`.
Git trusts only the exact source-bound checkout for one read, not a global
wildcard. No checkout/home permissions are relaxed.

Each application exec receives a bounded private package, an inherited loopback
listener and Unix boundary socket. It checks the root parent peer, drops all
supplementary groups, has no Docker access, validates configuration and performs
real SQL identity/ACL preflight before READY. The parent records stable process
identity and pidfd before delivering secrets; readiness requires the exact
frame and live owned listener. The existing private broker checks the permitted
database kind and fresh relay/container identity for each new SQL connection.

Vite/Chromium run as the hosted runner with supplementary groups removed, using
the existing reviewed drivers and private stdin protocol. They receive public
pins and their own synthetic voter credentials, not DB credentials/service keys.
These trusted CI programs are not a demonstration of VM browser OS isolation.

Shutdown closes browser/frontend contexts, then application pidfds in reverse
order, private evidence, the public closure, relays and exact CI-owned database
resources. Code cleanup checks recorded device/inode/type/owner and removes
only recorded entries, without recursive deletion. If application ownership or
shutdown cannot be verified, code/evidence/leases/databases are preserved and
the job fails; the fresh hosted runner remains the final containment boundary.
No local persistent-resource deletion policy changes.

## Real scenario requirements awaiting Ubuntu execution

1. Guarded containers, source snapshot, both relays, SQL bootstrap/migrations,
   two-voter installer and eight runtime role ACL checks complete.
2. Deliberately stale retained container and network identities are checked
   against real fresh Docker inspection; supervisor and SQL factory must refuse.
   Fresh relay restart and real SQL connection must then succeed. This tests
   stale identity fencing, not an actual Docker container/network replacement.
3. Real Admin HTTP creates the election, candidates and signed frozen keyset.
   Only trusted eligibility/key fixtures use privileged setup; no accepted
   ballots or finalized elections are seeded.
4. Interrupted OPEN and CLOSE reconciliation fail closed; OPEN and unreconciled
   CLOSED Tally requests are denied without allocating jobs.
5. Two distinct RA processes and browser contexts authenticate, obtain native
   CIRCL signatures, finalize/verify credentials and commit anonymous ballots.
   Existing browser assertions check absent identity headers/cookies, original
   blinded request shape, invalid signature/envelope rejection, duplicate 409,
   local receipt recomputation and subsequent receipt recovery.
6. Tally verifies the matching retained RSA key/configuration, decrypts both
   envelopes, commits A=1/B=1 and signed snapshot/report, and is idempotent.
   A separate wrong-authority verifier must fail without changing that result.
7. The existing Publication suite checks premature/unenrolled/Voter/Tally-token
   denial, missing/tampered evidence, rollback invisibility, concurrent identical
   publication and immutable PUBLISHED evidence. The unenrolled Admin slot uses
   real Admin authentication for a distinct fixture principal, not a fabricated
   bearer or a production authentication override.
8. Existing public verifier checks independent pins, signatures, configuration,
   aggregates, pagination, both receipts, unknown receipt NOT_FOUND and tampering.
   Board/Tally/Admin/RA ACL denials, session logout and owned cleanup complete.

Expected fixed checkpoint sequence includes guarded `containers`, `relay`,
`bootstrap`, `migrations`, `voters`, `runtime_acl`; then `guarded_connections`,
`transport_denials`, `execution_closure`, service readiness, Admin finalization,
`publisher_authorization`, `voter_a_authenticated`, `accepted_first`,
`voter_b_authenticated`, `accepted_second`, `close_interrupted`,
`close_reconciled`, `tally`, `evidence`, `idempotency`,
`configuration_rejected`, publication/evidence/ACL checkpoints, `receipts`,
`acl`, `cleanup` and `complete`. A complete PASS requires final job success,
not merely the appearance of an earlier checkpoint. Errors remain sanitized.

## Exact changed-file inventory

New:
- [Dedicated workflow](../.github/workflows/guarded-full-election-e2e.yml).
- [Guarded election coordinator](../scripts/guarded_full_election_e2e.py).
- [Hosted application execution adapter](../scripts/guarded_election_services.py).
- [47 focused offline regressions](../tests/test_guarded_full_election.py).
- This review report.

Modified:
- [Guarded CI controller](../scripts/guarded_local_runtime_ci.py): optional
  post-ACL composition callback and preservation on unsafe application shutdown.
- [Existing frontend process helper](../scripts/real_voting_e2e.py): optional
  child factory; default behavior retained.
- [Existing browser/Tally helpers](../scripts/voting_tally_e2e.py): optional
  child factory and exact expected signing-key ID; legacy defaults retained.
- [Source-binding policy](../deployment/local_demo_policy.py): bind new trusted
  composition files and existing reused helpers.
- [Public plan](../deployment/evote-local-demo-plan.json): source digest only.

Both legacy workflows, production launchers, connection factories, relay workers,
all migration files, dependency locks, frontend production code and frozen
cryptography remain unchanged. Both stashes and the three existing untracked
reports remain intact.

## Actual local validation

| Check | Actual result |
|---|---|
| Complete backend/crypto pytest | 1,511 passed, 2 existing Linux-only skips |
| New composition regressions | 47 passed, included above |
| Frontend | 167 passed |
| Existing synthetic browser suites | 23 passed: authentication 7, voting 7, Admin 4, Tally 2, Board 3 |
| TypeScript recovery | 2 passed |
| Frontend TypeScript/production and crypto TypeScript builds | PASS |
| Installed npm trees, pip check and pinned backend dependencies | PASS |
| Python/JSON/YAML/Bash syntax | 197 / 8 / 14 / 92 checked successfully |
| Static migration graphs | RA 15 revisions/head bf932d0f8702; Voting 6/head f8b31c2d970a |
| Source-bound public preflight | OFFLINE_VALIDATED_NOT_DEPLOYED; execution_ready=false |
| Changed-source secret patterns and manual boundary review | PASS within inspected scope |
| Whitespace/diff integrity and original report hashes | PASS |
| Native Go and new real guarded full election | NOT RUN locally; Go unavailable; Ubuntu execution pending |

An initial frontend run selected the global Python without rfc8785. Re-running
with the existing project virtualenv selected passed all 167 tests; no dependency
or assertion was changed. An initial ad hoc syntax-check command had an encoding
name typo; the corrected complete syntax pass produced the counts above.
Offline socket/protocol and simulated lifecycle tests do not prove Linux pidfds,
native service execution, Docker isolation or real PostgreSQL transactions.

## Publication and deployment gate

Ready for human source review; **not yet verified for publication as a passing
guarded full-election gate**. After separate approval, publish the reviewed patch
and inspect the new workflow on its exact commit. Its exact branch push and
manual triggers are scoped; permissions are contents:read, no secrets or artifact
uploads. Pinned Node 24.22.3, Python 3.11.9, Go 1.25.14, locked installs, native
CIRCL/vector gate and existing regression suites precede the real journey.
Existing standalone real component workflows are retained unchanged; their
legacy published-port resource profiles are not invoked inside this zero-port
guarded gate.

Ubuntu still must prove the relocated Python/dependency closure, distinct UID
service access, READY/listener/pidfd behavior, SQL through both relays, evidence
mirror, full PUBLISHED journey and cleanup. A successful future run will not
prove actual Windows/VM/SSH deployment, guest/host ownership, no shares or host
database forwarding, pinned SSH, persistent custody/restart, TLS, coercion
resistance or complete end-to-end tally correctness. Those remain separate
review and live-evidence requirements. The trusted controller/root OS can access
test keys; this is not hardware key isolation. Timing and public encrypted
credential/receipt correlation limitations of the frozen design remain.
