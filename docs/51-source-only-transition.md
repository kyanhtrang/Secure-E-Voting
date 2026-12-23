# Source-only custody transition — implementation and operator review

**F1–F3 update:** use [document 52](52-reviewed-runtime-corrections.md) for current
execution-export, bootstrap, BOOT and operator commands. The command examples and
boot limitations below record the preceding implementation and are not the
current execution procedure. Do not edit descriptor-hashed boot contracts manually.

**Not deployment authorization.** No VMware guest or real custody has been used.
The uncommitted frontend correction and this coordinator require independent
review before publication and a separate approval before guest activation.

## Scope and trust

Only the frontend correction and transition entrypoints/tests/docs are allowed
source differences. Backend services, SQL, migrations, dependency locks,
cryptographic protocols and role topology cannot change. Plan differences are
limited to `source_digest`; candidate construction retains every identifier.
The coordinator decrypts/validates custody and rewraps the identical JSON payload
under the new plan AAD, with fresh outer salt/nonce. It never calls material
generation, SQL, Docker, bootstrap, migration, account installation or evidence
rollback. Inner encrypted private PEM strings, passwords, verifier salts/digests,
recovery material, IDs and public exports are preserved exactly.

The operator/root OS and independently approved source manifests remain trusted.
A manifest revision label is provenance, **not proof of commit contents**. Compare
its per-file hashes with the independently reviewed commit/export and reject
untracked unexpected files. The manifest excludes .git, node_modules, .venv,
__pycache__, .pytest_cache and dist; normal repository ownership checks still
inspect installed dependencies. Neither this nor the existing plan fingerprint
is complete executable attestation. Python/Node/signer paths and hashes remain
bound by the existing contract. No malicious-root/host or storage anti-rollback
protection is claimed.

The trusted bridge lives in the candidate release. Independently verify its
whole release and Python/dependencies before execution. Additionally require an
out-of-band tool digest: SHA256 of canonical JSON mapping these four paths to
their exact SHA256 file hashes: deployment/local_demo_policy.py,
deployment/local_runtime_custody.py, deployment/local_runtime_transition.py,
scripts/local_demo_transition.py. Canonical JSON is sorted keys, compact
separators, ASCII, no NaN (same as policy.canonical). Do not accept a digest merely
because the unverified tool prints it. The expected digest is an external review
input, never embedded in its own code. Both new trusted entrypoints are in the
plan source enumeration. Final candidate plans are built only after final code
and source manifests are fixed; the checked-in example is never activated.

## Paths and generations

Do not relocate live original artifacts. Source roots and executables remain
at explicitly reviewed absolute paths, e.g. original /opt/evote/app and candidate
/opt/evote/app-next. ROOT is resolved from each module's own __file__; the source
probe inserts only that verified root with isolated Python, sets cwd explicitly,
and invokes each release's own plan/contract validators and ownership checks.
No /opt/evote/app constant is substituted into another release. Existing venv,
Node and native signer stay at their original independently hashed paths.

Private store (precreated root:root 0700, outside both source trees and registry):

```text
/var/lib/evote/transitions/
  active.json                     # regular file, atomic selector
  <generation-id>/                # root 0700
    ready.json                    # release manifest, hashes, parent, authorization
    original-plan.json            # exact enrolled original bytes
    original-runtime.json         # exact original contract bytes
    evote-local-demo-plan.json     # matched plan; exact original on enrollment
    evote-local-runtime.json       # derived effective contract, distinct from original
    evote-local-<profilehex>/
      custody.enc                 # original ciphertext copy or prepared new envelope
  event-<id>.json                  # exclusive durable records; no secret payload
  selector-<id>.json               # possible interrupted, inactive selector staging
```

All generations retain the original registry path, controller.lock inode,
public pin files, container IDs, UID/GIDs, evidence paths and executable hashes.
The effective contract differs only in generation-specific custody_directory and
approval.plan_digest. Its custody leaf name satisfies the existing Custody path
restriction; every ancestor is root-owned/non-writable. No symlink `current` or
multi-file in-place activation is used. Original live plan/contract/vault are
untouched; enrollment copies their exact bytes before selecting the enrolled
generation. No automatic deletion, pruning, adoption or overwrite of staging.

Source relocation/import and effective-contract probes use the REAL historical
release, not a patched old validator. The bridge independently validates old
source+plan, new source+candidate plan, then uses unchanged envelope primitives.
It does not ask the new validator to accept an old source_digest.

## Locking, authorization and state machine

Every supported invocation acquires registry/generation.lock **before reading
active.json**. Managed run retains it across source validation, selection and
the entire child-controller lifetime. Non-run operations also acquire the same
existing controller.lock. Managed run does not hold that second lock: its
historical/current child controller acquires it normally. Lock inodes are never
replaced. The root controller inherits the gate descriptor, retaining the flock
even if its launcher is killed; service subprocesses do not inherit it. Signals
are forwarded through a pidfd and the launcher waits for the exact child to exit.
This closes the supported pre-lock select/start race without changing
the historical controller. Direct root invocation of archived controllers can
bypass the gate; retire old shell launch helpers and do not claim malicious-root
protection.

ENROLL/PREPARE/ACTIVATE/ROLLBACK each prints a bounded public request containing
old/new plan digests, profile, release identity hash, contract identity hash and
guest approval. Activation/rollback additionally bind generation/descriptor and
old effective-contract identities. The operator types ACTION plus SHA256 of the
canonical request. The CLI recomputes/validates this before mutation; activation
and rollback never reuse preparation approval. Passphrases use local getpass,
not argv/environment/files or agent input. CLI enrollment specifically requires
revision 489af915698a0a2bd82c29ce836cd6f76ef383c6 and original plan digest
4788d8aa371f8aec8764a2e1bb373cc61150e6ed9edb3fd491405ddab7399978.

```text
unenrolled --ENROLL--> OLD_ACTIVE
OLD_ACTIVE --PREPARE--> NEW_READY (old remains selected)
NEW_READY --ACTIVATE--> NEW_ACTIVE
NEW_ACTIVE --explicit compatible ROLLBACK--> OLD_ACTIVE
partial/inconsistent artifact --> REFUSE and preserve
```

PREPARE always requires new explicit authorization and is not a recovery action.
ACTIVATE verifies the currently selected parent, target, exact source allowlist,
unchanged original contract and payload equality again. ROLLBACK is one hop to
the exact recorded parent and applies the same reversed source-only restrictions.
No SQL state is restored or edited. Same migration/protocol files and hashes are
mandatory; unknown schema/backend changes require a different reviewed upgrade.
Database emptiness is not assumed. Existing launch/resume checks still apply.

The coordinator also checks current guest approval, absence of application/relay
listeners and known worker/signer/Vite processes. Unknown/unresolved state refuses
the operation; it is not killed. This is not an independent hypervisor audit.

## Future operator sequence — do not execute without guest authorization

1. Independently verify original/candidate release trees, original plan and
   actual deployment identity. Confirm read-only guest/container evidence and a
   coordinated backup; preserve any nonempty election state and all journals.
   Do not infer emptiness from the earlier failed frontend launch.
2. Keep original artifacts and code unchanged. Install the reviewed candidate
   tree with unchanged locks and executable paths; provision the frontend caches
   using the ORIGINAL profile and existing accounts per document 50.
3. Precreate /var/lib/evote/transitions root:root 0700. Keep the ORIGINAL registry
   directory root:root 0700. The store and registry must not contain one another.
4. Produce public per-release manifests with the `manifest` action; independently
   compare their files against approved source exports and record their canonical
   SHA256 values outside the installation. Manifests alone do not authorize
   their contents. Store reviewed manifest files outside the source trees so
   generating a manifest does not change the source inventory.
5. Define this guest-only Bash helper using explicitly reviewed values:

```bash
transition() {
  /opt/evote/venv/bin/python /opt/evote/app-next/scripts/local_demo_transition.py "$@" \
    --store /var/lib/evote/transitions --registry /var/lib/evote/registry \
    --python /opt/evote/venv/bin/python --python-digest "$REVIEWED_PYTHON_SHA256" \
    --tool-digest "$REVIEWED_TOOL_SHA256"
}
# Read-only manifest output; replace revision with the full approved revision.
transition manifest --source /opt/evote/app --revision 489af915698a0a2bd82c29ce836cd6f76ef383c6 \
  > /var/lib/evote/review/old-release.json
transition manifest --source /opt/evote/app-next --revision "$REVIEWED_FIX_SHA" \
  > /var/lib/evote/review/new-release.json
# Only after independent manifest review and stopping owned apps/relays:
transition enroll --release /var/lib/evote/review/old-release.json --release-digest "$OLD_RELEASE_DIGEST" \
  --old-plan /var/lib/evote/review/evote-local-demo-plan.json \
  --old-runtime /var/lib/evote/review/evote-local-runtime.json
transition prepare --release /var/lib/evote/review/new-release.json --release-digest "$NEW_RELEASE_DIGEST"
# Review the returned target ID and public request before separately authorizing:
transition activate --generation "$PREPARED_GENERATION"
transition run
```

No key generation, Docker start/create, bootstrap, migration, eligibility grant,
operator/voter recreation or public-pin replacement belongs in this ceremony.
The managed controller retains its normal interactive actions and may later
initialize/resume an election only through the existing approved workflow.

## Recovery, durability and rollback

Each staging write uses exclusive/no-follow creation, root ownership, one hard
link, mode0600, bounded bytes, file fsync and parent-directory fsync. Generation
directories are exclusive 0700 creations. Ready metadata is written last and
reopened/validated. Selector staging is synchronized before same-directory
atomic replacement of regular active.json and parent fsync. Audit events are
separate exclusive files; an incomplete event cannot redefine selected state.

After an interrupted operation, preserve everything and run `transition recover`.
It validates the actual selected complete generation and current guest approval,
then records reconciliation. It never rewraps again, finds a newest directory,
changes the selector, guesses from timestamps or deletes partial files. Missing,
malformed, mismatched or incomplete selected state refuses recovery. Incomplete
unselected directories remain for human review. Interrupted first enrollment
without a valid selector requires explicit operator review, not auto-enrollment.

A successful selector replacement followed by audit failure means the new
generation may already be active even if the CLI reports REFUSED. Inspect/recover
before any retry. A failed preparation never activates its partial generation.
Fresh boot approval remains mandatory: this strict source-only operation rejects
guest/boot contract changes. Reboot reapproval is a separate reviewed operation;
do not silently update archived contract hashes or bypass verify_vm.

For rollback: stop owned managed applications/relays, retain DBs/volumes/evidence,
and explicitly authorize `transition rollback --generation "$PARENT_GENERATION"`.
Then use `transition run`. The original ciphertext and new envelope remain intact.
Historical source restores its known frontend startup defect; software rollback
is not database snapshot rollback. Root/VM backups can roll back local selector
history: there is no hardware monotonic counter or malicious-root defense.

Process interruption and injected filesystem errors test logical consistency;
they do **not** establish power-loss durability. Actual guest filesystem/mount,
fsync semantics, storage/hypervisor durability, reboot reapproval, real database
continuity and VMware activation need independent live acceptance.

## Local validation record and exact commands

Validation uses synthetic custody and an intentionally nonempty retained-state
sentinel, not the guest's plan/custody or a PostgreSQL server. The historical tree
was exported with `git archive` from 489af91; the candidate is a separate root-owned
snapshot of the pending changes. Its all-a revision label is a synthetic fixture,
not a published commit. Source, contract, ownership, hashing, encryption, files,
locks, subprocesses, signals and pidfds are real. Only live guest approval is
mocked in the transition fixtures. Source probes still run both releases' actual
validators. The signer contract uses /usr/bin/true as an executable-binding
stand-in: this does not claim CIRCL execution or native signer interoperability.
The launcher race test substitutes a root controller stand-in only after real
generation selection/source verification; real frontend tests run Node/Vite.

Fresh results:

- Linux WSL2 full transition/frontend sweep: **71 passed** before final BOM and
  canonical-type guard hardening. Includes three real non-root frontend identities,
  16 fsync ENOSPC injection points, partial-write ENOSPC, selector/journal faults,
  actual process interruption, inherited gate lifetime, TTY/non-echo checks,
  cross-source rejection, idle unknown service-UID refusal and rollback.
- Final encoding/type hardening: **8 passed**, including a complete source-only
  enrollment/prepare/activate/recover/rollback flow on final code and byte-exact
  BOM enrollment. An initial BOM adapter supplied str to the bytes-only parser;
  the regression caught it and it was corrected. No unresolved test failure.
- Additional final actual managed selection/start gate race: **1 passed**.
- Final Windows relevant custody/plan/approval/runtime/lifecycle/composition
  regression: **407 passed, 59 skipped** (Linux/explicit-opt-in cases skipped).
- Offline public-plan preflight and whitespace checks: PASS, execution_ready=false.
- Reused from frontend correction: **167 frontend tests**, TypeScript and
  production build PASS; frontend/dependency locks unchanged in this phase.
- Hosted CI for these uncommitted changes: **NOT RUN**.
- Real VMware approval/enrollment/transition, PostgreSQL continuity, native CIRCL
  compatibility and physical power-loss/reboot recovery: **NOT RUN**.

Actual Linux environment: existing Ubuntu24.04 WSL2, kernel
6.18.58.1-microsoft-standard-WSL2, Python3.12.3, Node24.22.3, npm11.19.1 and
Vite8.3.8. Windows checks used the existing Python3.11 project environment and
supported PSYCOPG_IMPL=python/libpq18 configuration. Test-only numeric identities
must be unused; run in isolated scratch roots, never on the real installation.

Windows command (working directory: guarded-local-runtime worktree):

```powershell
$env:PATH='C:/Program Files/PostgreSQL/18/bin;'+$env:PATH
$env:PSYCOPG_IMPL='python'
& 'C:/Users/kyanh/Downloads/E-Voting/Secure-E-Voting/.venv/Scripts/python.exe' -m pytest `
  tests/test_local_runtime_transition.py tests/test_guarded_frontend_startup.py `
  tests/test_guarded_local_runtime.py tests/test_local_demo_policy.py `
  tests/test_local_demo_lifecycle.py tests/test_local_runtime_resume.py `
  tests/test_guarded_full_election.py -q --tb=short
& 'C:/Users/kyanh/Downloads/E-Voting/Secure-E-Voting/.venv/Scripts/python.exe' -I -S `
  scripts/local_demo_preflight.py check --public-plan deployment/evote-local-demo-plan.json
git diff --check
```

Linux commands, after preparing isolated root-owned old/candidate exports and
locked Linux dependencies (these paths are the local scratch lab, NOT VMware):

```bash
lab=/var/lib/evote-frontend-check.Q98wLt
cd "$lab/releases/new"
export EVOTE_TRANSITION_OLD_SOURCE="$lab/releases/old"
export EVOTE_TRANSITION_NEW_SOURCE="$lab/releases/new"
export EVOTE_FRONTEND_LINUX_NODE="$lab/node/bin/node"
"$lab/venv/bin/python" -m pytest tests/test_local_runtime_transition.py \
  tests/test_guarded_frontend_startup.py -q --tb=short
# Final focused checks after the narrow encoding/type corrections:
"$lab/venv/bin/python" -m pytest -q --tb=short \
  tests/test_local_runtime_transition.py::test_original_plan_bom_support_keeps_duplicate_rejection \
  tests/test_local_runtime_transition.py::test_source_allowlist_rejects_python_equal_json_type_changes \
  tests/test_local_runtime_transition.py::test_contract_allowlist_rejects_numeric_type_substitution \
  tests/test_local_runtime_transition.py::test_original_bom_plan_is_enrolled_byte_exact \
  tests/test_local_runtime_transition.py::test_real_sources_enrollment_prepare_activate_recover_rollback \
  tests/test_local_runtime_transition.py::test_controller_inherits_gate_after_launcher_is_killed \
  tests/test_local_runtime_transition.py::test_guest_approval_is_dispatched_to_selected_release
"$lab/venv/bin/python" -m pytest -q --tb=short \
  tests/test_local_runtime_transition.py::test_actual_launch_selection_and_start_are_inside_shared_gate
```

Development runs interrupted when code changed are not counted as completed
validation. The final source fingerprint was refreshed after implementation;
the example profile was retained and no actual deployment plan was edited.
After documentation/review changes, generate release manifests again from the
final approved export; do not reuse fixture manifests as production authority.

### Remaining operational blockers

Independent code/release-manifest review and guest authorization are outstanding.
The actual original plan/digest, contract, public exports, ciphertext ownership,
container/volume identity, filesystem durability and nonempty database state must
be independently checked on the guest; none was inferred from the failed startup.
The managed gate must replace supported shell launch helpers before activation.
Fresh boot approval remains mandatory. F2's explicit generation-aware operation
is described in document52; ordinary stale paths still fail closed. Its local
validation does not authorize VMware use or manual edits to hashed artifacts.
Missing/corrupt selector recovery also requires operator review, never automatic
generation selection. GO for independent review; NO-GO for guest activation now.

## Identity-compatible historical baseline

The bounded identity extension does not alter `source_only`, `contract_only` or
`boot_only`. Source preparation remains based on the current effective contract.

An identity generation uses schema2 and an identity proof; legacy descriptors
remain byte-exact and readable. Its source parent is null, boot derivation is
null, and its proof points to the exact historical origin and durable transaction.
The original plan/runtime, current plan bytes and original ciphertext are copied
exactly. The effective contract changes only Voting UID and derived custody path.

The supported chain is historical clean source -> stale enrollment/BOOT ->
identity-compatible historical generation -> source prepare/activate -> later
BOOT -> compatible historical software rollback. The source candidate's parent
is the identity-compatible generation. Original UID generations remain forensic
artifacts, not selectable rollback targets after completion. No SQL, account,
ballot, evidence or custody-material rollback is performed. Historical software
rollback can restore the known frontend startup failure.

After a durable barrier, all ordinary managed operations refuse until completion.
Use `transition identity-recover --transaction EXACT_ID` only with the same boot
and an independently verified exact state. If NSS is unchanged, explicitly
authorize IDENTITY_RESUME and retain the locks for the operator step. If NSS is
the exact authorized result, review IDENTITY_COMMIT. Neither path changes NSS.
Malformed records, partial generation files, unrelated filesystem/NSS changes,
an unexpected selector or a changed boot require independent recovery review.
Never delete a barrier, force-select, automatically reverse the UID or repair
partial artifacts. A committed selector with missing audit can be reconciled only
for the exact reserved generation; no custody rewrap or second UID mutation.
