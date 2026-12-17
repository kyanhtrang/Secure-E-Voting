# Guarded election: execution parent review

Baseline 1306164fe2b7762d350d53a455ded46e7468d764. Review only. No publication,
workflow dispatch, VM access or database operations are authorized by this report.

## Pre-change security contract

The hosted Linux root controller calls authorize and validates the plan before
creating an exclusive code directory under /opt. Its direct parent must be a
root-owned directory without group/other write, on an executable mount. Existing
copy opens every Linux source component without following symlinks, checks
device/inode, type/mode, UID/GID, single link, size, mtime and ctime, and
verifies the staged bytes by SHA-256. Only atime may drift. The approved public
tree is fingerprinted again at destination. The interpreter, stdlib, installed
packages, libpython and native signer are staged separately. Files seal to 0444,
directories and executables to 0555. The signer verifier checks ancestors too.

The application supervisor validates distinct non-root UIDs/GIDs and restricted
accounts, probes staged imports and executable access with empty supplementary
groups, and uses inherited private pipes, listener, boundary broker and pidfds.
No SQL setup password or unrelated service key belongs in the public snapshot.
Private journal and evidence remain under /run. Shutdown verifies the complete
worker transcript and closes applications before deleting code. Unresolved
children block deletion. Only recorded root-owned identities and exact directory
contents are eligible for reverse cleanup. No recursive deletion or VM fallback.

The failed hosted job reported destination_parent, before staging. Its exact
owner/mode/mount was not recorded. The [image build script](https://github.com/actions/runner-images/blob/ubuntu24/20261129.29/images/ubuntu/scripts/build/configure-system.sh#L15)
sets writable permissions on /opt, a strong explanation, not a live observation.

## Decision and lifecycle

Use /var/lib as the single candidate base for the disposable controller's
private per-run hierarchy. This avoids the hosted tools directory and keeps
executables separate from /run state. The name is not evidence of trust:
walk /, /var and /var/lib with directory FDs, no-follow opens and pre/post
device/inode checks. Refuse non-directories, non-root ownership, group or
world write and a noexec destination. No fallback or global chmod.

1. Observe the old parent read-only. The fixed legacy_parent value reports
   accepted or a rejection class on this runner only; it cannot retrospectively
   establish permissions on [the failed run](https://github.com/kyanhtrang/Secure-E-Voting/actions/runs/49959304614).
2. Use exclusive mkdir relative to the verified base with 128 random bits.
   Record the ancestor and parent identities. Reject collisions and inherited
   default ACLs. The new parent starts at 0700; code is a separate owned child.
3. Preserve descriptor-based copy, sealing and source verification. Only after
   validating service accounts, apply a Linux access ACL via the open parent
   descriptor. Require exact numeric entries: root rwx, named service UIDs
   execute only, group and other none, mask execute only. Mode 0710 displays
   the ACL mask, not traversal for the owning group. Verify ACL bytes again on
   subsequent ownership checks. No supplementary groups are granted.
4. Probe each service's staged interpreter/imports and signer access without
   credentials. Refuse listing or writing the parent. Require an unrelated
   nobody UID to be denied traversal. The hosted job installs Ubuntu acl tools
   if absent; absent support or failed verification is fatal.
5. On closure verification or cleanup, re-walk the trusted chain and compare
   identities. Recheck recorded entries immediately before removal. Remove
   the parent only by matching identity and nonrecursive rmdir. Unknown entries
   or unresolved processes block removal. Root, kernel, runner image and trusted
   setup inputs remain in the trust boundary. This cannot protect against a
   malicious root or prove VM deployment safety.

Diagnostics distinguish parent_owner, parent_permissions, unsafe_ancestor,
parent_symlink, parent_noexec, parent_identity, destination_create, parent_acl,
service_access, runtime_imports, source_copy, source_binding, digest,
closure_cleanup and parent_cleanup. Only allowlisted labels are logged.

## Scope and local validation

- [Staging and ownership](../scripts/guarded_election_services.py)
- [Regression tests](../tests/test_guarded_full_election.py)
- [Guarded election workflow](../.github/workflows/guarded-full-election-e2e.yml)
- [Public source digest](../deployment/evote-local-demo-plan.json)
- This report. Earlier reports are not part of the patch.

Windows: 1,646 backend/crypto tests passed, four skipped. The focused subset
had 182 passes, two skips. The four Linux checks cover directory FD/mount
semantics, descriptor copy/cleanup, listener ownership and pidfd identity.
The new cases include directory owner/mode, ancestor, symlink, mount, identity
substitution, collision, repeated creation, initialization rollback, refusal to
delete unexpected entries and exact ACL comparisons. Local doubles do not prove
Linux access. The positive service UID and negative nobody probes require CI.

Vitest 167 passed; browsers 23 passed (7 auth, 7 voting, 4 Admin, 2 Tally,
3 Board); recovery 2 passed. TypeScript, production and crypto builds, pip
check, pinned backend dependencies and both npm trees passed. Syntax: 197
Python, 8 JSON, 14 YAML, 92 Bash bodies. Migration graphs: RA 15 at
bf932d0f8702, Voting 6 at f8b31c2d970a. Offline preflight passed with
execution_ready=false. Native Go unavailable locally. No Docker, PostgreSQL,
SSH, VM or hosted workflow executed for this patch.

## Acceptance after separate approval

Verify both workflow and job conclusions on the exact published SHA. Require
the separate guarded runtime gate through restart, denials and cleanup. For the
election gate, inspect containers → relay → bootstrap → migrations → voters →
runtime_acl → guarded_connections → transport_denials → execution_parent →
source_staged → service_access → execution_closure. Then require application
readiness, admin_draft, admin_finalize, open_interrupted, open_reconciled,
open_tally_denied, publisher_authorization, voter_a_authenticated,
accepted_first, voter_b_authenticated, accepted_second, close_interrupted,
close_reconciled, tally, evidence, idempotency, configuration_rejected,
publication_evidence, publication_rollback, publication_concurrent,
public_verification, publication_immutable, board_acl, receipts and acl.
Application cleanup requires the four transitions and shutdown through EOF;
require both cleanup checkpoints and complete. Report downstream stages as
not reached after failure, distinguishing independently observed cleanup.
New hosted result: NOT RUN. No merge or deployment approval implied.
