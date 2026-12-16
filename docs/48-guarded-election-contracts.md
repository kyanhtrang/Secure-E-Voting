# Guarded election helper compatibility review

Local source review on fb0f197570f0d2920686a9e2067a69d5af7688d6.
The prior reports 43–47 remain historical. Neither separate baseline run
proves this composition. No hosted execution or deployment in this review.

## Reading the matrix

Paths below are relative to scripts unless qualified. G = guarded_full_election_e2e.py
(election unless otherwise named); S = guarded_election_services.py;
A = admin_voter_e2e.py; R = real_voting_e2e.py; J = voting_tally_e2e.py;
F = full_election_e2e.py; D = deployment/local_runtime_database.py.
All hosted rows still require an Ubuntu run on the exact reviewed SHA.
Coverage: G-test = tests/test_guarded_full_election.py; baseline = existing
Admin/Voting/Tally/Board safety, component or browser suites, not live proof.
No implicit filesystem, key, process or database prerequisite for pure checks.

Shared contract for every database row: controller-only fixtures use the
corresponding guarded migrator and transaction-local owner through G.fixture.
Runtime uses D.connection_factory, never a fixture. Each connection requires
a fresh broker/relay lease, fixed loopback 55432 RA or 55433 Voting, explicit
credentials, owned PG18 database/marker/owner, exact effective D.RPCS and
definer checks. No legacy Target, published port, direct container-IP SQL,
role grant change or service-file fallback. Setup, maintenance and migrations
also use relays but have their own identity checks, not runtime privileges.
Context exit commits on success or rolls back on error and closes. HTTP
helpers require loopback, no redirects, expected status and sanitized errors;
unexpected status, invalid evidence, wrong rows, unexpected SQL success,
timeout or missing checkpoints fail the job. Error bodies are not evidence.

| Source → guarded caller | Inputs → outcome / failure; transaction and authority | Compatibility, regression / hosted proof needed |
|---|---|---|
| guarded_local_runtime_ci.run, raw_connect, HostedApproval.check → G.main | Node/signer paths only; new plan, fresh internal containers, bootstrap, migration heads bf932d0f8702 and f8b31c2d970a, two voters, operator enrollment, all runtime factories before callback | Guarded baseline; callback replaces smaller scenario, not default CLI. Verify real provisioning and reverse cleanup by ID/labels. |
| local_runtime_relay.RelaySupervisor.hosted, verify, restart; D.check_acl → G.transport_denials, S broker | Dedicated relay users, sealed three-module snapshot, private leases; stale saved container/network IDs must fail before SQL; re-inspect and reconnect | G-test doubles; live inspection vs deliberately stale saved IDs, not physical replacement. Separate runtime gate covers actual restart. |
| S.ExecutionClosure, public_sources, Applications.start, Supervisor._broker, BoundaryClient, local_runtime_apps.create_app → G.application_resources/start | Root-owned /opt code, Python/site and signer, role UIDs, private config and inherited listener; bounded READY after real DB preflight | G-test: RA import chain voting_tally_auth → A → R → voting_disposable_integration → tests.voting_helpers required two missing tracked modules. Only tests/__init__.py and tests/voting_helpers.py added to source binding. Verify installed runtime relocation, owner, permissions and listener natively. |
| local_runtime_custody._materials, Custody.public_inventory, service_package; local_runtime_apps.public_keyset, key_ids, private_key → G and G.Publication.configure | Fresh synthetic verifier/key inventory; public SPKI/pins only to Board; private subsets strictly by role; profile IDs derived independently of HTTP | Package and key mismatch tests; verify original Tally RSA key survives, no secret argv/artifacts. Trusted controller holds synthetic keys for fixtures and rollback proof. |
| A.http, create_election, checkpoint → G | Admin login/session, draft, candidates, update, keysets, finalize; voting_admin_login operation/mutate/read; manifest authority signs, ra_election_publisher_login prepares. Returns UUID/base path after signature, both keys, digest, frozen immutability and eligibility checks | G-test actual helper with signed bundles. Diagnostic accepted, explicit synthetic-local catalogue label from public_keyset (not a plan JSON field). Legacy omission uses scenario, including response_loss and closed_first. Unknown/ambiguous entries rejected. |
| local_demo_runtime.bind_election; A.policy_state → G | Verified bundle and public inventory; RA fixture checks committed publication and sets both eligibility flags. Compare Voting config/signature and RA bytes/digest, enabled and closed flags on fresh connections | Baseline and G-test; verify actual state table below. No credential or ballot seeding. |
| A.publisher_denied → legacy only; S.InterruptedPublisher → G transitions | Private admin_transitions slot, existing Admin bearer/role, signed election UUID, hash and actor. Real RAPublisherStore prepare/reconcile, exact complete publisher ACL; no REVOKE in guarded path | G-test actual AdminService.transition and store with SQL double. Legacy fixture intentionally unchanged; revocation would reject even prepare in guarded profile. Verify 503 and successful retry for both operations. |
| voting_tally_auth.SessionStore, BoundSessions, BoundIssuance, check_session, check_authentication → RA A/B and G | Separate voter UUIDs, subjects, verifiers, ra_auth_login scoped session RPCs, digest/TTL, cross-voter, expired, revoked and third-identity denials; ra_issuance_login policy/reserve/complete and recovery, private CIRCL child | Existing auth tests; verify two HTTP logins, catalogue denial then availability, real blind signatures and logout. Third identity is a negative fixture only. |
| R.Connections, frontend, S.public_child; J.browser, send, browser_event, read_line → G | Five distinct factories; Vite public pin/loopback targets, runner UID without supplementary groups, private Chromium input; one receipt per browser then recovered event and exit zero after publication | Existing real-voting-tally.mjs checks genuine encryption, blinded RA request, no identity/cookies to Voting, 201, duplicate 409, malformed 422, digest and recovery. Verify native Chromium/Vite access and pidfd cleanup. |
| J.assert_ballots → G | Voting fixture compares committed receipt set and count, RA fixture checks one reservation/issuance/audit per supplied voter; voting_ballot_login only acceptance/receipt RPCs | G and baseline tests; verify distinct receipts after each browser and again after recovery. Empty voter tuple checks ballots only. |
| J.tally_http, verify_report, verify_database → G | Separate voting_tally_login and operator; run/report/session RPCs; OPEN and unreconciled CLOSED 409, zero jobs, then one successful job. Retained RSA decryption key and Ed25519 evidence key, private 0700 vault, exact profile evidence ID | Signed aggregate tests; live A=1 B=1, accepted=valid=counted=2, invalid=0, signed snapshot, stored bytes, audit, retry and wrong-pin 503. Legacy ID default retained. |
| local_demo_runtime.mirror_evidence; F.trust_value, Publication.publish/get/reject_voter, F.http → G.Publication | Root copies signed files from Tally 0600 into Publisher-only 0750 mirror as 0640. Independent pins, voting_publication_login input/finish and voting_board_login read_public/catalogue read-only. Admin outsider 403, Tally/voter 401, premature 409, unpublished 404 | G-test inheritance and Board tests; verify native group access, mirror tampering 503, recovery without changing original. |
| F.Publication.finish, before_publication, board_postgres_ci.aggregate_rows → G | Compare signed report and input; real uncommitted finish invisible, rollback, four concurrent HTTP publishes plus retry, identical bundle and single PUBLISHED state. Optional UI hook remains no-op | Existing publication assertions; verify concurrency and lock behavior. No legacy Board provisioning or target factory. |
| F.Publication.independent_checks, expect_invalid, verify_publication.py, immutability → G | Public evidence and independent pins, both receipts VERIFIED, unknown NOT_FOUND; wrong anchors, signatures and modified snapshot rejected. Conflicts P6403, immutable evidence P6405/P5303 | Existing Board verifier tests; verify offline subprocess and HTTP pagination/privacy. Public inclusion does not prove individual choice correctness. |
| F.Publication.acl, runtime_role, acl_check; A.admin_acl, R.acl/deny, voting_tally_auth.check_acl, tally_postgres_ci.check_acl → G | Exact role membership, RPC sets, owner/path, audit actor, no PUBLIC execute; direct SQL must raise 42501 at statement, not connection. No runtime owner access | Baseline ACL and G-test missing reconcile denial; verify live catalogues and SQLSTATEs. |
| S.Transcript, shutdown, Applications.close; G.application_resources; F.failure, guarded_local_runtime_ci.failure → G.main | READY, private STOP, STOPPING, verified pidfd TERM, worker cleanup, STOPPED and EOF, exit zero. Reverse stop; preserve unresolved resources, primary and cleanup failures, fixed diagnostics | G-test races/framing/cleanup. Verify native Uvicorn signal replay, CIRCL close, no retained writers, safe teardown. No VM approval is inferred. |

## Transition oracle

VotingAdminStore commits each mutation under the dedicated operation lock.
OPEN prepares first; CLOSE stops acceptance first, then prepares. The private
worker uses the same verified Admin session and real SQL store. It checks
the signed digest, actor, election and operation sequence. On attempts 1 and 3
a fresh guarded psycopg transaction runs the real reconciliation function,
checks its returned policy and forces rollback before forwarding AdminError
through normal HTTP translation. Attempts 2 and 4 use the ordinary commit path.
Worker cleanup requires all four steps; unrelated failures cannot produce a
passing transcript. No client-controlled fault parameter or privileged fallback.

| Request | HTTP | Voting phase / ready | RA policy | Additional oracle |
|---|---|---|---|---|
| OPEN first | 503 | OPEN / false | absent | STAGED key, authenticated catalogue 503, no ballots |
| OPEN retry | 200 | OPEN / true | enabled | Exact catalogue bundle; OPEN Tally denied |
| CLOSE first | 503 | CLOSED / false | still enabled | Both receipts committed; Tally 409, zero jobs |
| CLOSE retry | 200 | CLOSED / true | disabled | Closed tombstone, then real tally and publication |

The former guarded OPEN retry expected false for enabled, contradicting both
AdminService.transition and policy_state. Explicitly checking true is required.
These are expected hosted states, not results of local SQL execution.
