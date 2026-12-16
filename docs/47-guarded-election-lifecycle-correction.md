# Guarded election lifecycle correction: human review

Branch `feat/guarded-local-runtime`, HEAD unchanged at
`fb0f197570f0d2920686a9e2067a69d5af7688d6`. This report supplements the
[original integration review](./46-guarded-full-election-e2e.md), which is
preserved unchanged. No commit, push, CI dispatch, local Docker/PostgreSQL,
migration execution or VM deployment occurred. New Ubuntu integration: NOT RUN.

## Confirmed cause and propagation

The original `Applications.close()` entered ownership verification and signal
delivery only when `poll()` returned None. An already-exited application, whether
code 0 or 7, fell through to `record('stopped')`, descriptor cleanup and success.
The coordinator consequently had no lifecycle error to propagate. The previous
47 composition tests did not exercise that branch.

Poll followed by SIGTERM and a zero return code also leaves an ambiguity: the
child can exit on its own between observation and signal delivery. Return code
alone cannot establish controller authorization. The public-child context had a
related premature-exit problem for its long-lived Vite process. Chromium differs:
the existing driver intentionally exits 0 after the private recovered event,
which the unchanged browser helper explicitly verifies.

## Correction

Application configuration stdin remains private and open after initialization.
The parent observes the exact owned child and checks liveness before writing the
fixed ASCII `STOP` frame. Only that private request enables the worker's shutdown
event and `STOPPING` acknowledgment. The parent requires the exact acknowledgment,
checks liveness/identity again, and signals the exclusive pidfd with SIGTERM.
The worker emits `STOPPED` only after ExitStack closes the application resources,
including the native signer. The parent requires exit 0 and that completion
frame. An unsolicited signal, premature zero/nonzero exit, broken request pipe,
missing/incorrect frame, nonzero shutdown result or timeout is fatal. No sleeps
were introduced. A late initial READY may be consumed only for partial startup
whose readiness was not already consumed; READY is never a shutdown ack.

Shutdown proceeds in reverse creation order and continues after a child's
failure. Reaped, exclusively created children have their descriptors released;
failed children are recorded as failed, never successfully stopped. Live or
ambiguous children retain pidfds, code, private state, leases and databases.
Ownership failure never authorizes a signal to a different/reused PID.

Close is terminal: repeating successful close is a no-op; repeating failed close
raises the retained failure without signalling again or converting it to success.
The retained lifecycle exception stores all original failure objects privately.
The coordinator preserves the original election error and attaches independent
cleanup errors. Safe cleanup continues when no unresolved child remains.
Startup cleanup and the public-child context also preserve primary failures.
CI returns nonzero and emits only fixed flags such as `cleanup_failure=true`,
`multiple_failures=true` and `resources_preserved=true`, never exception text.

Vite is required to remain alive until controller teardown. The external Vite
program retains its existing SIGTERM termination convention; it does not gain
the application worker's private acknowledgment protocol. Browser natural exit
is accepted only within the existing verified recovered-event/zero-exit journey.
These hosted public programs remain trusted CI code, not VM OS-isolation proof.

## Focused regression coverage

19 additional deterministic offline cases, plus all 47 existing cases, pass:
premature exits 0/7/signal; normal STOP/ack/pidfd/completion; repeated success and
failure close; exits during observation, request delivery, acknowledgment and
signal delivery; malformed/missing ack; timeout; nonzero termination; missing
completion; partial startup with pending READY; reverse cleanup with a crashed
sibling; cleanup failure after crash; original election failure plus cleanup
failure; and sanitized nonzero CI propagation. Tests check signal targets,
descriptor closure, retained resources, stop ordering and absence of successful
stop records. These mocks are not actual Linux process or PostgreSQL evidence.

## Actual validation on the corrected checkout

| Check | Result |
|---|---|
| Complete backend/crypto pytest | 1,530 passed; 2 existing Linux-only skips |
| Composition tests | 66 passed, included above: original 47 plus 19 new |
| Frontend | 167 passed |
| Existing browser suites | 23 passed: authentication 7, voting 7, Admin 4, Tally 2, Board 3 |
| TypeScript recovery | 2 passed |
| Frontend TypeScript/production and cryptography TypeScript builds | PASS |
| pip check, pinned backend dependencies and installed npm trees | PASS |
| Python / JSON / YAML / Bash syntax | 197 / 8 / 14 / 92 checked successfully |
| Migration graphs | RA 15 revisions, head bf932d0f8702; Voting 6, head f8b31c2d970a |
| Refreshed source-bound public-plan preflight | OFFLINE_VALIDATED_NOT_DEPLOYED, execution_ready=false |
| Secret-pattern/source review and whitespace | PASS within inspected scope |
| Native Go, new Ubuntu guarded full election and VM/SSH | NOT RUN |

Existing skips require actual Linux /proc listener ownership and pidfd identity.
Go is unavailable in this local environment. No Linux execution is inferred
from mocked process tests or synthetic browser services.

## Exact scope and security review

This repair changes [the application adapter](../scripts/guarded_election_services.py),
[coordinator cleanup/reporting](../scripts/guarded_full_election_e2e.py),
[composition regressions](../tests/test_guarded_full_election.py) and the
[public plan source digest](../deployment/evote-local-demo-plan.json).
This additional report makes the complete integration **11 files**, rather
than overwriting the tenth file's prior review findings. The other ten paths
remain exactly those inventoried in the original review.

Legacy workflows, relay-worker source and its 15 conditions, guarded SQL factory,
production VM approval checks, migrations, grants, roles, key packages, trusted
execution closure, fixed relay endpoints, internal Docker networking, and
election/crypto wire formats are unchanged. No Docker-published DB ports or
legacy transport fallback were added. The native CIRCL and real browser election
assertions remain in place. Both original stashes, the three prior untracked
reports and the original integration report are preserved.

Ready for publication review of the corrected source, not publication or
deployment execution. Ubuntu still must demonstrate the new native shutdown
handshake with Uvicorn/CIRCL, distinct UID access, actual pidfds/listeners, real
SQL through relays, complete PUBLISHED election and safe failure cleanup. The
eleven-file patch must be reviewed before separately approving publication.
Existing Windows/VM ownership, SSH trust, no shares/host DB forwarding, custody
and persistent restart prerequisites remain separate and unverified.
