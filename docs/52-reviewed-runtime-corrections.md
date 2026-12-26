# F1–F3 corrections: execution exports and boot approval

This addendum supersedes the execution-cache and boot-recovery instructions in
documents 50/51. Implementation/local synthetic validation only. No commit,
publication, actual custody transition, VMware access or deployment is authorized.

## F1: establish execution provenance before project imports

`scripts/local_demo_transition.py` starts with built-in sys only and rejects
non-isolated or cache-writing interpreter invocation. Use **python -I -B**.
The remaining bootstrap is stdlib-only. Before importing any project module it:

1. Verifies root-owned, non-writable source/ancestors and regular single-link
   project files; rejects symlinks and oversized inventories/files.
2. Rejects any project __pycache__ directory, .pyc or .pyo, including sourceless
   bytecode and caches under dist. It never deletes them.
3. Compares both the externally approved four-file tool digest and an externally
   approved **whole coordinator inventory digest** before project imports.
4. Disables project-cache writes and only then enters the project application.

Inventory digest = SHA256(canonical JSON mapping relative project file paths to
their exact SHA256 bytes). Excluded: .git, node_modules, .venv and .pytest_cache.
No dist/bytecode exclusion is used to conceal executable project artifacts.
The four-file tool digest remains as described in document51. Neither expected
digest is embedded in source, avoiding circular fingerprints. The bootstrap
entry script itself must be independently checked with a trusted external
SHA256 implementation before execution; a self-check cannot bootstrap trust in
an attacker-controlled entry script/interpreter. The whole export must match
the independently reviewed commit/snapshot, not merely a revision label.

Each selected-release probe repeats the stdlib clean-export check **before**
inserting that release into Python's import path; verifies the actual imported
ROOTs; and runs its own plan/contract/guest validators with -I -B. Managed old and
new root controllers also use -I -B. The corrected supervisor adds -B to worker
launches. Historical source is unchanged: its non-root workers cannot populate
root-owned read-only source, and its privileged parent now has -B. Third-party
dependencies, interpreter/stdlib, native libraries and trusted root remain a
separate TCB; complete executable attestation is not claimed.

### Safe export procedure (future approved guest work only)

Do NOT remove caches from /opt/evote/app or overwrite the historical deployment.
Create a separately reviewed clean execution export of 489af91, e.g.
/opt/evote/releases/489af91-clean, and a clean corrected export. Export tracked
source from the approved Git revision; apply only the approved pending patch to
the candidate. Do not copy .git, __pycache__, *.pyc/*.pyo, .venv or generated dist
from the deployed tree. Install/copy pinned, root-owned Linux dependencies into
each clean export without granting service write permission. Keep the existing
venv, Node and signer at their unchanged contract paths. Review raw file hashes
and ownership before generating manifests. A rejected export is preserved for
review; no cache cleanup or permission repair is automatic.

Plan fingerprints are relative-source based; the old plan still validates under
the clean historical source. ROOT/import cwd derive from the explicitly approved
export. Custody and evidence stay outside both source roots. The original source,
contract, plan, ciphertext, public pins and journals remain unchanged. Do not
assume third-party packages are authenticated solely by ownership or version pins.

## F2: boot-only derived generations

The normal source-only allowlist is unchanged: only source_digest may differ.
Ordinary run, prepare, activate, rollback and recover require current live boot
approval and continue to reject stale generations.

The separate REAPPROVE_BOOT path holds the same generation/controller locks,
checks quiescence (listeners, known workers, all declared service/relay UIDs),
then validates stale source/plan/contract/ciphertext structurally. A selected
release's new observation probe substitutes **only the observed kernel boot ID**
into a temporary approval object and invokes that release's full normal live
guest validator. Machine/product identity and every non-boot field must match.
This does not claim the archived stale approval passed live validation.

The operator must freshly type the independent host-review acknowledgement and
authorize REAPPROVE_BOOT plus its public request digest. The request binds old/
new boot IDs, selected and target generation/descriptor, new generation ID,
release, unchanged plan digest, old/new effective-contract identities and guest
review. A boot change during authorization invalidates the request.

The derived generation copies **identical plan bytes and ciphertext**, never
calling unseal/seal or requesting a custody passphrase. Effective runtime changes
only boot_id and the mechanically derived custody directory. A full selected-
release live validation runs before synchronized atomic selection and audit.

Layout extends document51 with:

```text
<generation>/
  original-plan.json, original-runtime.json  # immutable enrollment originals
  base-runtime.json                         # immediately approved input baseline
  evote-local-demo-plan.json                 # unchanged bytes for BOOT
  evote-local-runtime.json                   # derived effective contract
  evote-local-<profilehex>/custody.enc        # exact copy for BOOT
  ready.json                                # hashes + derived_from + boot proof
```

Normal source preparation now uses the **currently approved effective contract**
as base-runtime, not the archived original boot. Forensic originals remain byte
exact. Boot lineage is checked recursively with cycle/depth rejection (maximum
32 generations); indefinite history compaction is not implemented.

Source-parent linkage is distinct from boot derivation. Reapproving a stale
rollback parent creates a verified boot-derived copy of that exact permitted
source parent; it does NOT select it. A separate ROLLBACK authorization and the
existing payload/source compatibility checks are required to select it. Arbitrary
generation selection and unrelated machine, role, key, topology or plan changes
remain prohibited. No database/evidence state is rolled back.

```text
ordinary source: OLD_ACTIVE -> PREPARED -> NEW_ACTIVE
boot current:   STALE_SELECTED -> explicit BOOT -> FRESH_SELECTED_COPY
boot parent:    STALE_SOURCE_PARENT -> BOOT_TARGET_PREPARED -> explicit ROLLBACK
first stale:    UNENROLLED -> ENROLL_STALE (no selector) -> explicit BOOT -> ACTIVE
```

### Stale first enrollment and interruption

ENROLL_STALE authenticates original custody under the original plan, preserves
exact original artifacts, and checks fresh host observation without selecting
the stale contract. It writes a bounded pending-enrollment record. BOOT requires
the explicit returned enrollment ID; no timestamp/directory guessing is allowed.

Before the first selector commit, an exclusive enrollment-locked record is fsynced.
If interruption leaves no selector after that barrier, recovery fails closed and
requires independent operator review. It must not silently reenroll, repeat a
rewrap, or use pending enrollment as a force-select mechanism. If the selector
was committed but audit failed, normal recover verifies the selected fresh
generation and records reconciliation. Missing/malformed ordinary selectors
still fail closed. All partial/original/new artifacts are retained.

## Exact future operator flow — NOT executed by this implementation task

Compute bootstrap anchors from an **independently approved** coordinator manifest
outside the exports, using trusted Python/stdlib only (not importing project code).
Its `files` map must already have been checked against the approved source export.
This prints coordinator digest first, four-file tool digest second:

```bash
/opt/evote/venv/bin/python -I -B -c 'import hashlib,json,sys; f=json.load(open(sys.argv[1]))["files"]; h=lambda x:hashlib.sha256(json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()).hexdigest(); print(h(f)); print(h({n:f[n] for n in ("deployment/local_demo_policy.py","deployment/local_runtime_custody.py","deployment/local_runtime_transition.py","scripts/local_demo_transition.py")}))' \
  /var/lib/evote/review/approved-coordinator-release.json
```

Hash the entry script itself externally before invoking it. Do not generate a
manifest from an unverified directory and call that independent approval. Source
or documentation changes require refreshed reviewed inventory anchors; no anchors
are embedded back into the code or deployment plan.

After independent code/export/digest review and separate guest authorization:

```bash
# Set these public review values from independent verification, not tool TOFU:
: "${REVIEWED_TOOL_SHA256:?}" "${REVIEWED_COORDINATOR_SHA256:?}" "${REVIEWED_PYTHON_SHA256:?}"
transition() {
  /opt/evote/venv/bin/python -I -B /opt/evote/app-next/scripts/local_demo_transition.py "$@" \
    --store /var/lib/evote/transitions --registry /var/lib/evote/registry \
    --python /opt/evote/venv/bin/python --python-digest "$REVIEWED_PYTHON_SHA256" \
    --tool-digest "$REVIEWED_TOOL_SHA256" --coordinator-digest "$REVIEWED_COORDINATOR_SHA256"
}
# Generate/review manifests OUTSIDE both exports; old source uses clean export:
transition manifest --source /opt/evote/releases/489af91-clean \
  --revision 489af915698a0a2bd82c29ce836cd6f76ef383c6 > /var/lib/evote/review/old-release.json
transition manifest --source /opt/evote/app-next --revision "$REVIEWED_FIX_SHA" \
  > /var/lib/evote/review/new-release.json
# Current original boot: ordinary enrollment (local passphrase prompt).
transition enroll --release /var/lib/evote/review/old-release.json --release-digest "$OLD_RELEASE_DIGEST" \
  --old-plan /var/lib/evote/review/evote-local-demo-plan.json --old-runtime /var/lib/evote/review/evote-local-runtime.json
# INSTEAD, if the original contract is stale: enroll-stale with those same args,
# then explicitly seed current approval using the returned enrollment ID:
transition reapprove-boot --generation "$STALE_ENROLLMENT_ID"
# After any subsequent reboot, with a valid selected generation:
transition reapprove-boot
transition prepare --release /var/lib/evote/review/new-release.json --release-digest "$NEW_RELEASE_DIGEST"
transition activate --generation "$PREPARED_GENERATION"
transition run
# Later recovery: use actual selector, never automatically regenerate/rewrap.
transition recover
# If source parent is stale, prepare its boot-derived copy first:
transition reapprove-boot --generation "$PERMITTED_SOURCE_PARENT"
transition rollback --generation "$RETURNED_BOOT_TARGET"
```

Do not execute placeholder alternatives as one linear script. Choose enroll OR
enroll-stale from observed state. Stop owned apps/relays before maintenance; keep
containers, volumes, accounts, ciphertext and election/evidence state. Bootstrap,
migrations, key generation and account installation are not upgrade steps. Source
upgrade rewrap requires its existing local passphrase ceremony; boot-only approval
does not. Rollback preserves data and may restore the old frontend failure.

## F3: lock-test assurance

The cross-process test now sets explicit import root and cwd outside the project,
requires INITIALIZED, expects BlockingIOError/EAGAIN with a dedicated status,
rejects stderr/import failures, and includes an unlocked ACQUIRED control. No
production locking change was made to compensate for the inadequate assertion.

Validation also reproduced a separate quiescence false positive: a root shell
copy command mentioning `local_runtime_frontend.mjs` was mistaken for a worker
by whole-command substring matching. Matching now parses actual interpreter,
module and script arguments. Service/relay UID checks and listener checks remain
unchanged. Benign shell/eval mentions are not runtime launches; actual supported
Python/Node/controller/relay/signer argv remain refused during maintenance.

## Proposed integration validation — NOT RUN here

1. Reuse existing disposable PG18 guarded fixtures. Retain nonempty OPEN, CLOSED,
   TALLIED and PUBLISHED elections; compare credentials/role bindings, ballots,
   issuance tombstones, snapshots, reports, signatures, public pins and receipts
   before/after source rewrap, BOOT and rollback. Avoid logging private credentials.
2. Exercise the real pinned CIRCL signer using retained synthetic keys and the
   existing interoperability gate; no new signer service/platform.
3. After publication approval, wire the clean-export and boot tests into isolated
   Ubuntu CI. Current historical CI passes are not validation of these changes.
4. Separately approve VMware enrollment/reboot/activation. Independently verify
   original plan digest, ciphertext, executable hashes, SSH pin, hypervisor/guest
   boundaries, all three real frontend identities and complete election recovery.
5. Separately exercise storage durability on the intended filesystem/hypervisor.
   Process kills, ENOSPC injection and fsync ordering are not physical power-loss
   proof. Preserve originals and every interrupted generation for review.

## Validation receipts for this correction (local, synthetic only)

- Focused F1/F2/F3 suite: **43 passed**. Real root-owned exports, crypto/file
  operations, locks and subprocesses; live guest approval is a stateful test
  boundary. The filesystem matrix reuses already validated immutable sources
  while retaining real generation/contract/hash checks; it is not repeated live
  source/guest attestation for every fsync index.
- Existing Linux generation/frontend sweep: **44 passed then 1 failed** at audit
  recovery because benign shell copy text matched the old quiescence substring
  detector. This was NOT counted as a completed pass. The benign-process failure
  was independently reproduced before correcting argv classification.
- After that correction: failed audit case plus the remaining existing lifecycle
  and three-identity frontend cases: **35 passed**. Real frontend HTTP, module,
  CSS and dependency loading under separate non-root identities was included.
- Final clean export: **16 passed** for timestamp/unchecked/sourceless cache
  rejection, bootstrap-before-import rejection, approved coordinator bootstrap,
  no cache repopulation, no-decrypt BOOT, wrong stale-enrollment mode, repeated
  boots, source prepare/activation/boot-derived rollback, and argv classification.
- Final relevant Windows suite: **415 passed, 104 skipped** (platform/opt-in
  skips). Offline plan preflight and whitespace checks PASS; execution_ready=false.
- Reused, not re-executed here: 167 frontend unit tests, TypeScript and production
  build from the frontend correction; no UI source or dependency lock change here.
- Disposable PostgreSQL continuity, real signer/CIRCL, hosted Ubuntu CI, VMware
  enrollment/reboot/activation and physical power-loss durability: **NOT RUN**.

One development sweep was intentionally interrupted when code/test fixtures were
updated; partial runs are not completed evidence. Two initial generation/lock
checks also passed before the broader suites. No real guest, custody, database,
container, volume, account, credential or private key was accessed/recreated.

### Exact local test commands

Linux scratch layout: `/var/lib/evote-f123.A1veqv/{old,new,final}` are clean source
exports (historical Git archive and curated candidate snapshots), not /opt/evote
or VMware paths. Existing locked Linux dependencies and copied interpreter/Node
were reused from `/var/lib/evote-frontend-check.Q98wLt`. Test source and ancestors
were root-owned, non-writable to service UIDs, with no project bytecode. Results
and JUnit files were written outside source exports. Python3.12.3/WSL2 versus the
Windows Python3.11 environment is not an assertion of identical guest toolchains.

```bash
base=/var/lib/evote-f123.A1veqv
cd "$base/new"
export EVOTE_TRANSITION_OLD_SOURCE="$base/old"
export EVOTE_TRANSITION_NEW_SOURCE="$base/new"
export EVOTE_FRONTEND_LINUX_NODE=/var/lib/evote-frontend-check.Q98wLt/node/bin/node
test_python=/var/lib/evote-frontend-check.Q98wLt/venv/bin/python
"$test_python" -B -m pytest tests/test_runtime_review_corrections.py -q --tb=short -x \
  --junitxml="$base/f123-final.xml"
# Interrupted broad sweep's receipt is regressions.xml/log, not a full pass.
"$test_python" -B -m pytest tests/test_local_runtime_transition.py \
  tests/test_guarded_frontend_startup.py -q --tb=short -x --junitxml="$base/regressions.xml"
# Final source uses final/; rerun failed case + remainder, not the 44 passed cases:
cd "$base/final"
export EVOTE_TRANSITION_NEW_SOURCE="$base/final"
"$test_python" -B -m pytest -q --tb=short -x \
  'tests/test_local_runtime_transition.py::test_selector_commit_recovery_does_not_rewrap[audit]' \
  tests/test_local_runtime_transition.py::test_real_gate_and_existing_controller_lock \
  tests/test_local_runtime_transition.py::test_wrong_passphrase_and_tampered_custody_do_not_stage \
  tests/test_local_runtime_transition.py::test_process_kill_keeps_a_matched_selected_generation \
  tests/test_local_runtime_transition.py::test_gate_covers_selection_start_and_interrupted_child_lifetime \
  tests/test_local_runtime_transition.py::test_bounded_inputs_and_secret_safe_cli \
  tests/test_local_runtime_transition.py::test_managed_session_retains_tty_and_non_echo_prompt \
  tests/test_local_runtime_transition.py::test_partial_ciphertext_write_enospc_preserves_old_selection \
  tests/test_local_runtime_transition.py::test_controller_inherits_gate_after_launcher_is_killed \
  tests/test_local_runtime_transition.py::test_real_source_validators_reject_cross_paired_plans \
  tests/test_local_runtime_transition.py::test_directory_nofollow_and_store_inode_replacement \
  tests/test_local_runtime_transition.py::test_quiescence_rejects_idle_unknown_service_uid_process \
  tests/test_local_runtime_transition.py::test_original_bom_plan_is_enrolled_byte_exact \
  tests/test_local_runtime_transition.py::test_actual_launch_selection_and_start_are_inside_shared_gate \
  tests/test_guarded_frontend_startup.py --junitxml="$base/remainder.xml"
"$test_python" -B -m pytest -q --tb=short -x \
  tests/test_runtime_review_corrections.py::test_manifest_and_probe_reject_excluded_executable_cache \
  tests/test_runtime_review_corrections.py::test_bootstrap_rejects_cache_before_any_project_import \
  tests/test_runtime_review_corrections.py::test_bootstrap_rejects_unapproved_source_before_project_import \
  tests/test_runtime_review_corrections.py::test_coordinator_clean_bootstrap_positive_and_no_cache_repopulation \
  tests/test_runtime_review_corrections.py::test_boot_reapproval_preserves_plan_ciphertext_and_never_decrypts \
  tests/test_runtime_review_corrections.py::test_enroll_stale_requires_an_actually_different_boot \
  tests/test_runtime_review_corrections.py::test_repeated_boot_source_prepare_and_boot_derived_rollback \
  tests/test_runtime_review_corrections.py::test_quiescence_matches_launch_arguments_not_incidental_text \
  --junitxml="$base/final-proof.xml"
```

Windows relevant regressions (working directory: guarded-local-runtime worktree):

```powershell
$env:PATH='C:/Program Files/PostgreSQL/18/bin;'+$env:PATH
$env:PSYCOPG_IMPL='python'
& 'C:/Users/kyanh/Downloads/E-Voting/Secure-E-Voting/.venv/Scripts/python.exe' -B -m pytest `
  tests/test_runtime_review_corrections.py tests/test_local_runtime_transition.py `
  tests/test_guarded_frontend_startup.py tests/test_guarded_local_runtime.py `
  tests/test_local_demo_policy.py tests/test_local_demo_lifecycle.py `
  tests/test_local_runtime_resume.py tests/test_guarded_full_election.py -q --tb=short
& 'C:/Users/kyanh/Downloads/E-Voting/Secure-E-Voting/.venv/Scripts/python.exe' -I -B -S `
  scripts/local_demo_preflight.py check --public-plan deployment/evote-local-demo-plan.json
git diff --check
```

### Review recommendation and limits

GO for independent re-review of these local corrections; NO-GO for publication
or operational use until separately approved. Original reproduction now rejects
cached executable artifacts before project imports, rather than relying on -B.
Ordinary stale paths remain blocked; explicit BOOT preserves cipher/plan bytes.
The corrected lock test cannot credit import failure as contention.

Fresh live approval, independently reviewed final release/bootstrap manifests,
actual original artifact verification, cache provisioning and normal lifecycle
acceptance remain prerequisites. Earlier local generation schema is not silently
migrated. Missing/corrupt selector or interrupted initial selection after its
barrier requires explicit independent recovery review; no force-select is added.
History is bounded to 32 ancestry steps, not unlimited automatic compaction.
No malicious-root, HSM/zeroization or complete dependency-execution attestation
claim is made. HEAD, both stashes, main and the historical reports are preserved.


## Frozen-release compatibility delta (19 December 2026)

Preparation only; stop for independent delta review before commit/publication.
No VMware or real custody operation has occurred. The existing 13 exact allowed
paths are retained. The additional inventory was finalized before extending
`SOURCE_CHANGES`; the only additions are:

| Exact additional path | Required purpose |
| --- | --- |
| [.github/workflows/guarded-full-election-e2e.yml](../.github/workflows/guarded-full-election-e2e.yml) | Extend the existing pinned Ubuntu job, fetch the historical commit, explicitly opt into root Linux cases and retained SQL continuity. No new workflow. |
| [scripts/guarded_full_election_e2e.py](../scripts/guarded_full_election_e2e.py) | Optional maintenance callbacks at OPEN/CLOSED/TALLIED/PUBLISHED; leave the default full-election journey intact. |
| [scripts/guarded_election_services.py](../scripts/guarded_election_services.py) | Seal the additional public validation export and restart the same verified application identities on retained loopback ports. Explicit Node executable slot has a 256 MiB bound; other files retain 64 MiB. |
| [scripts/guarded_release_integration.py](../scripts/guarded_release_integration.py) | Hosted-only orchestration reusing the existing owned PostgreSQL and election fixtures, native signer and execution closure. |
| [tests/test_release_compatibility.py](../tests/test_release_compatibility.py) | Historical-to-candidate exact-path compatibility and negative content/path regressions. |

Production correction: append exactly those five literals to `SOURCE_CHANGES`.
No directory, wildcard, dynamic exception, source validation bypass or automatic
content approval is added. Add the new hosted entrypoint to policy `SOURCE_FILES`.
The other three changed integration script/workflow paths were already covered.
The new test is outside the plan fingerprint but remains in the independently
reviewed complete release/coordinator inventory. Coordinator four-file tool
coverage remains unchanged; its digest changes through the modified transition
module. Full coordinator inventories must be freshly reviewed after the delta.
The example plan remains inactive: only its mechanically derived source digest
is refreshed. No final published commit identity exists yet; the tests' synthetic
40-character revision label is not a claim of Git provenance. Content hashes,
not that label, establish the local snapshot comparison.

### Fresh local checks and limits

- Windows focused policy/existing guarded-election/compatibility regressions:
  **270 passed, 3 skipped**. Skips require an explicit clean Linux export or
  Linux-only kernel/process facilities; not credited as integration evidence.
- Windows compatibility/source/plan/contract/custody regressions:
  **31 passed, 90 skipped**. The 90 opt-in Linux cases are not executed by
  Windows. They remain explicitly selected by the hosted root job.
- WSL2 clean root-owned historical/candidate exports, compatibility only:
  **10 passed, zero skipped**. Actual baseline Git archive and candidate bytes
  cover the original 13-path projection and final 18-path inventory. Rejects
  unrelated workflow/test/production paths, dot, traversal, duplicate separator,
  backslash aliases and a forged allowed-file hash before selected code runs.
- These results do not rerun or replace the previously reported frontend 167,
  TypeScript/build or independent F1/F2/F3/quiescence review evidence.

Reproduction from the guarded worktree (Windows, existing pinned environment):

```powershell
$env:PATH='C:/Program Files/PostgreSQL/18/bin;'+$env:PATH
$env:PSYCOPG_IMPL='python'
& ../Secure-E-Voting/.venv/Scripts/python.exe -B -m pytest tests/test_release_compatibility.py tests/test_guarded_full_election.py tests/test_local_demo_policy.py -q --tb=short
& ../Secure-E-Voting/.venv/Scripts/python.exe -B -m pytest tests/test_release_compatibility.py tests/test_local_runtime_transition.py tests/test_runtime_review_corrections.py -q --tb=short
& ../Secure-E-Voting/.venv/Scripts/python.exe -I -B -S scripts/local_demo_preflight.py check --public-plan deployment/evote-local-demo-plan.json
git diff --check
```

Linux compatibility invocation, using an independently constructed clean public
export (old = exact baseline archive; new = archive plus the 18 enumerated files):

```bash
cd "$candidate"
export EVOTE_TRANSITION_OLD_SOURCE="$historical"
export EVOTE_TRANSITION_NEW_SOURCE="$candidate"
"$test_python" -B -m pytest tests/test_release_compatibility.py -q --tb=short
```

### Hosted validation execution plan - NOT RUN

After delta review and separate publication approval, run both existing guarded
workflows against the SAME final published SHA. Do not combine historical or
partial runs into a new full-election pass. The full-election workflow retains
its default gate and actual Go/CIRCL tests/build/interoperability execution.
It then runs the following two additional steps with the same locked toolchain:

```bash
sudo -n --preserve-env=GITHUB_ACTIONS,GITHUB_SHA,RUNNER_ENVIRONMENT,RUNNER_OS,RUNNER_TEMP \
  "$EVOTE_TEST_PYTHON" -B scripts/guarded_release_integration.py \
  --node "$(command -v node)" --signer "$RUNNER_TEMP/guarded-election-signer" --linux-tests-only
sudo -n --preserve-env=GITHUB_ACTIONS,GITHUB_SHA,RUNNER_ENVIRONMENT,RUNNER_OS,RUNNER_TEMP \
  "$EVOTE_TEST_PYTHON" -B scripts/guarded_release_integration.py \
  --node "$(command -v node)" --signer "$RUNNER_TEMP/guarded-election-signer"
```

The first step provides explicit historical/current clean exports, locked Node
and real signer binding to all four transition/provenance/frontend/compatibility
test files. Any skip fails its JUnit check. Frontend cases run all three separate
non-root numeric identities against root-owned immutable source; HTTP config,
modules, CSS, optimized dependencies, ownership and shutdown are asserted.

The second step keeps the SAME real disposable PostgreSQL containers, volumes,
roles and databases through a nonempty election. At each of four lifecycle
boundaries it stops owned applications/relays, hashes ALL application table rows
and SQL object/role/ACL identities, preserves the actual endpoint/resource
identities and exact evidence files, performs enrollment/source transition/boot
reapproval/authorized rollback, restarts relays, compares observations and tests
all service-role connections using restored credentials. No retained fixture
recreation occurs between observations. It restarts the same application slots
on the retained loopback ports and continues the actual election/verification.
Reauthentication is deliberately outside the maintenance comparison. Recovered
custody is compared in full, including keys, credentials, verifiers and recovery
material; public pins and key IDs remain checked. Actual election signing uses
the built CIRCL signer, not an executable-binding stand-in.

Only guest identity observation/approval uses explicit synthetic adapters in
this hosted continuity harness. It does not attest VMware guest validation,
interactive managed-controller operation or full live VM recovery. The default
full-election gate separately preserves its original browser recovery journey;
the maintenance journey closes browsers at OPEN before quiescent transitions.
SQL continuity assertions and new maintenance orchestration are prepared but
**NOT RUN** locally: no disposable Docker daemon was available in WSL2. Native
CIRCL execution, fresh hosted gates, VMware enrollment/reboot/activation and
physical power-loss durability are **NOT RUN** in this delta. Process/fsync fault
injection is not physical storage durability evidence. No VM GO is implied.

Review recommendation: GO for focused independent review of the exact-path
boundary change and integration preparation; NO-GO for publication until that
review, and NO-GO for VMware enrollment/real transition/runtime activation until
the separate integration and operational gates pass. Preserve original artifacts,
stashes, baseline and historical reports; no commit or push in this correction.

Final offline AST/YAML structure, installed Python dependency check, fingerprint/preflight and whitespace checks: PASS. The example remains OFFLINE_VALIDATED_NOT_DEPLOYED. No hosted workflow was triggered.


### Complete final pending release inventory

The five additional paths are listed in the table above. The other 13 retained
reviewed paths are exactly:

- [deployment/evote-local-demo-plan.json](../deployment/evote-local-demo-plan.json)
- [deployment/local_demo_policy.py](../deployment/local_demo_policy.py)
- [deployment/local_runtime_processes.py](../deployment/local_runtime_processes.py)
- [deployment/local_runtime_worker.py](../deployment/local_runtime_worker.py)
- [deployment/local_runtime_frontend.mjs](../deployment/local_runtime_frontend.mjs)
- [deployment/local_runtime_transition.py](../deployment/local_runtime_transition.py)
- [scripts/local_demo_transition.py](../scripts/local_demo_transition.py)
- [tests/test_guarded_frontend_startup.py](../tests/test_guarded_frontend_startup.py)
- [tests/test_local_runtime_transition.py](../tests/test_local_runtime_transition.py)
- [tests/test_runtime_review_corrections.py](../tests/test_runtime_review_corrections.py)
- [docs/50-ubuntu-vm-runbook.md](./50-ubuntu-vm-runbook.md)
- [docs/51-source-only-transition.md](./51-source-only-transition.md)
- [docs/52-reviewed-runtime-corrections.md](./52-reviewed-runtime-corrections.md)

Exact production allowlist delta relative to the reviewed 13 literals:

```diff
-    'docs/52-reviewed-runtime-corrections.md'}
+    'docs/52-reviewed-runtime-corrections.md',
+    '.github/workflows/guarded-full-election-e2e.yml',
+    'scripts/guarded_full_election_e2e.py','scripts/guarded_election_services.py',
+    'scripts/guarded_release_integration.py','tests/test_release_compatibility.py'}
```

Historical untracked reports 43/44/45 are excluded from this 18-path inventory.
No final commit SHA is assigned before publication; release identities must bind
independently reviewed content manifests, not merely a revision label. The
original in-memory 13-path-only policy is explicitly reconstructed in a test:
it rejects the final integration delta, while the corrected exact policy accepts
it. Unapproved content at a permitted path still fails independent manifest
verification. No production validation behavior besides this enumerated boundary
and necessary fingerprint coverage is changed by this correction.

## Bounded identity extension: review and validation boundary

This uncommitted extension adds only managed start-containers/stop-containers
and Voting UID identity/identity-recover operations. It is not VMware permission.
New manager/CLI bytes require a new independently approved release inventory,
source fingerprint, plan and coordinator tool digest. The historical release and
its original artifacts are never edited. No broad source-path exception is added.

Identity phases are: validated -> separately authorized begin -> fsynced intent
barrier -> separately authorized operator change -> verified post-state ->
synchronized matched generation -> atomic selector -> durable audit -> complete.
The intent, host observation, identity proof, descriptor, audit and completion
records remain root-private and hash-linked. Completion does not delete evidence.
All managed dispatch checks the barrier after taking the stable gate. Lifecycle
children inherit that gate until they exit; each takes the unchanged controller
lock itself. Trusted root invoking archived code directly is outside this model.

Evidence is cooperative/bounded (4096 processes, one million filesystem entries,
300-second scan budget, bounded individual reads), not an atomic host census or
guaranteed hard I/O timeout. Incomplete/racing evidence refuses authorization.
Production ownership, all process UID/GID fields and supplementary groups remain
checked. Host UID and GID domains are not conflated. Normal application launch
uses verified live mappings; maintenance quiescence retains no namespace exemption.

Local synthetic host/guest adapters do not establish VMware or full PostgreSQL
continuity. Native account-tool fixtures operate only in private disposable
chroots; real workstation and VMware accounts must never be used. Process death,
simulated filesystem errors and actual power-loss durability are distinct gates.
The existing default full election, both Admin invalidation checks and four
retained continuity phases remain mandatory for future hosted acceptance.

Prepared integration hook: identity_postgres_continuity(phase, context, operation)
uses the existing real SQL snapshot machinery, requires two issuances and two
accepted ballots for the actual election, validates its exact phase and brackets
the reviewed fixture operation with container/network/volume-inode/evidence/SQL
comparisons. An isolated reviewed operator fixture must supply the operation; it
is not automatically scheduled by the default workflow and unit mocks are not
PostgreSQL evidence. The operation must use the real begin/commit protocol, stop
and restart the same owned DBs with retained secrets, and restart relay leases.
After wiring that fixture in hosted execution, retain all four default continuity
phases and independent tally/publication verification. Live Docker, complete
identity-plus-PostgreSQL execution and physical power loss remain separate gates.

## Stabilization contract v1 — bounded deployment, feedback before correction

This contract freezes the support envelope, not release or guest approval. It
does not certify the current candidate eligible. No arbitrary-host compatibility
is claimed. Compatibility corrections follow fast feedback, not the reverse.

### Supported environment and evidence

* Dedicated Ubuntu Server 24.04 LTS amd64, initial host user namespace, systemd
  255 semantics, qualified GA kernel, local files/systemd NSS and rootful Docker.
  Exact installation-image, kernel/systemd/Docker/runtime package revisions,
  package inventory, manager search paths and effective configuration must be
  recorded and independently qualified before deployment. Those exact revisions
  are not yet qualified: an OS family string is not sufficient evidence.
* Existing digest-pinned PostgreSQL 18 image and unchanged container, network and
  volume contracts. Verify actual mappings; account for future UID 0/999 and GID
  0/101/999 and observed supplementary groups. UID and GID domains stay distinct.
* Twelve verified dedicated nonlogin accounts, collision-checked candidate UID,
  supported visible local mounts, readable ownership/ACL evidence, complete
  relevant process identity and systemd/cron resource observations. No opaque
  account-associated resource stores. Unknown, inaccessible or changing required
  evidence refuses; no resource deletion or service masking to obtain admission.
* Trust administrative root, independently approved raw source/manifests, guest
  observation and installed account procedure. Hashes do not prove an inventory
  complete or protect against malicious root. Preserve the independent host
  resource review; profile checks never manufacture operator approval.

Unsupported v1 migration environments include additional NSS backends, hidden
or unsupported filesystems/resources, stopped remapped/rootless database mapping
assumptions, unproved namespace modes and DynamicUser/PrivateUsers combinations.
Generated links with a separately resolving logical unit remain refused until
their distinct proof is implemented and independently accepted. Templates,
aliases, drop-ins and activation edges remain subject to existing validators.
The two known refused classes are not waived by this contract.

### Invariants and acceptance boundary

Keep the generation/controller lock order, inherited lock lifetime, durable
identity barrier, separate BEGIN/operator/COMMIT authorization, exact UID-only
delta, fresh boot approval, exact plan/ciphertext copying and compatible lineage.
Keep production cryptography, SQL/ACL/session assertions, private credential
capability, quiescence and runtime isolation unchanged. Safe managed stop remains
available after runtime isolation refusal, but never bypasses a pending barrier.

Existing normal acceptance routing remains unchanged: both workflows, default
election, zero-skip clean-export suite, all four continuity phases, final
receipts/Admin invalidation and mandatory native identity/PostgreSQL completion.
Every actual sensitive operation revalidates mutable evidence. No feedback result
is cached as transaction authorization or substituted for retained-resource proof.

### Read-only developer feedback, before expensive execution

Consolidated correction localization: feedback records now include a fixed
allowlisted `reason` identifying the innermost production predicate. The
systemd_manager, systemd_link and systemd_namespace numeric identifiers follow
source order within the corresponding production function; they reveal no unit,
identity or configuration value. Unknown or injected identifiers become unknown.
The first localization iteration preserves predicate evaluation and refusal
policy. An unsupported semantic class is not accepted merely by labeling it.
The manager's unit-operand guard accepts the existing systemd character grammar
without excluding leading hyphens. Root mount names are valid; the actual show
invocation retains '--' before unit operands, including adversarial option-like
names. Length, character, shape, identity and configuration checks remain.

The internal production `identity_admission_feedback` function invokes the actual
manager snapshot, process observer, link validator and whole installed-unit
aggregate checker. It does not reconstruct their predicates or change admission.
It checks representative protected UIDs 999/30050 and supplied protected GIDs.
It continues independent link, manager and aggregate checks after safe refusals;
an aggregate refusal remains first-failure within that dependent graph. Omitted
unreadable/refused links make inventory incomplete, never eligible.

`execution_completed` means feedback reached its final reporting boundary, not
that admission passed. `evidence_complete` (also exposed as the compatibility
field `complete`) is false after any collector refusal, unavailable observation,
drift or budget exhaustion. `predicates_satisfied` and `eligible` additionally
require no reported refusal/conflict. Neither means full host eligibility.
Per-process failures are recorded without treating disappearance as absence;
subsequent independent process observations continue while budget remains.
Both UIDs require independent strict bounds 0 < UID < 2^32-1, exact integer
types (not booleans), and explicit inequality. The deadline is checked before
and after validator calls and at the final reporting boundary; the external
hard timeout remains mandatory.

Its fixed output categories are `conflict`, `unsupported`, `unavailable`,
`observation_drift`, `budget_exhausted`, and `refused` (the production refusal is
not specific enough to infer a cause). Counts saturate at 4096. No unit names,
PIDs, paths, configurations, identities or exception text are output. The 180s
cooperative budget is not a hard timeout; the caller imposes 240s. At most 4096
processes/records and 16384 unit-directory entries are examined. Production
subprocess timeouts remain in effect. There is no retry or mutation/cleanup.

On a prepared, reviewed disposable Linux environment, from the candidate root,
using its locked Python environment (root required), run:

```sh
timeout --signal=TERM --kill-after=10s 240s /ABS/LOCKED/PYTHON -B -c '
import json,sys
from deployment.local_runtime_transition import identity_admission_feedback
r=identity_admission_feedback(999,30050,[988])
print(json.dumps(r,sort_keys=True))
sys.exit(0 if r["eligible"] else 1)'
```

Exit 1 with the known refusal classes is a successful *feedback milestone*, not
a gate pass. Timeout/privilege errors fail the gate. Use this only on disposable
reviewed candidates without real credentials. No special operational CLI or
workflow dispatch interface is added. Dependencies and root visibility are
prerequisites; Docker, database initialization and the election are unnecessary
for this systemd/process stage. Full filesystem/NSS/database eligibility remains
an additional production requirement, not something this gate claims to prove.

### Unpublished candidate and approval boundaries

For local feedback, transfer a raw-blob export plus exact candidate overlays to
a disposable Ubuntu VM; externally verify the inventory, install only locked
dependencies, and run the command above. No Git history or real secrets are
required by this feedback stage. Preserve the export identity and measured time.
WSL is useful partial evidence, not the qualified deployment profile.

The approved isolated branch is `validate/identity-admission-wp2`. An exact push
filter in the existing Full Election workflow selects only the production
feedback job on that branch. The expensive acceptance job explicitly excludes
it, including normal manual dispatch on that branch. Existing feature pushes
and diagnostic-only dispatch retain their behavior. Do not open a PR or manually
dispatch another workflow for this fixture branch. No new workflow path or
historical allowance addition is required.

One authorized candidate commit/push triggers one feedback run. Further pushes
need separate approval. It installs locked Python dependencies, checks the exact
event commit and source fingerprint, and invokes the real production function
as root on ubuntu-24.04. It records tree, fingerprint, workflow hash, filtered
runner image/kernel/systemd identity, preparation/collector/post-preparation
time, and non-authorizing bounded results. Job and push-to-result time are
reported separately from Actions timestamps and the recorded push time.
No credentials, account provisioning, service changes, database operations,
Node/Go/browser/election setup or release acceptance are involved. The job has
read-only token permission, no persisted checkout credential and a five-minute
outer job bound. Dependency/network setup can exhaust that bound: report failure
rather than omit admission checks. Refusals propagate failure, not successful
eligibility. Inspect actual runner observations; synthetic reproduction is not
proof that both hosted refusal classes were encountered.

GO for consolidated corrections only after independent review of this contract
and gate, production-path reproduction of the known classes, bounded sanitized
failure controls and measured prepared-environment execution. HOLD acceptance
until exact profile revisions qualify, all required evidence is available, both
existing workflows pass and native R2 actually completes. Stop if a correction
requires weakening resource, identity, custody or transaction guarantees.

## Mandatory native identity gate (unpublished candidate)

The full retained journey now invokes a native identity fixture only after the
four continuity phases, final receipts and both Admin invalidation/ACL gates.
The unchanged default election does not perform account remediation.

The guarded resource controller authenticates its actual creation bootstrap
secrets against each retained cluster. A root, process-local capability binds
the secrets to the approved profile/plan resource fields and exact container
IDs. It returns encrypted custody only for an explicitly confirmed start/stop
operation after verifying the required live/cold owned state. It is not passed
to application configurations, pickled, logged or placed in an environment.
The existing private container secret-injection mechanism is unchanged.

The native fixture closes election workers and their registered public ACL,
retains the private evidence directory, and creates a separate clean execution
closure. It first stops databases through an enrolled matched generation.
Full production identity/resource evidence is required before any account
change. An unavailable/ineligible host fails the mandatory job, never skips.

On an eligible disposable CI runner only, the fixture reserves the free pinned
PostgreSQL UID for the dedicated Voting account as a controlled negative setup.
No application is launched with this overlap: the actual manager must refuse
run with OWNERSHIP, and its selected controller must successfully stop the same
databases. This is NOT an operational deployment/remediation instruction.

The fixture then performs the actual authorized BEGIN/operator UID change/COMMIT
under the generation and controller locks. It compares exact plan/ciphertext
bytes and identity lineage, restarts the same databases via the selected
controller, and compares nonempty SQL/role/ACL/resource/evidence observations
after restart, activation and compatible historical rollback. The original
application keys and database credentials are not regenerated.

Lifecycle confirmations and the fixture vault passphrase travel only over a
private in-memory PTY; echo must be disabled before the passphrase is written.
No plaintext credential artifact or raw console/error transcript is emitted.

Successful cleanup verifies the remediated NSS identity, stops owned relays and
databases, checks quiescence and closes only registered execution resources.
The disposable account is retained for runner teardown, never automatically
reversed. Ambiguous/failing remediation preserves resources and fails the job.
The native completion flag is mandatory for guarded_release completion; unit
wiring tests and absent Docker are not native acceptance evidence.

Historical source allowance: exactly twenty explicit paths, adding only
scripts/guarded_local_runtime_ci.py. This path permission does not approve
arbitrary content; independent manifests, source binding and authorizations
remain required. Local mocked controls do not establish hosted native success.

## Bounded Ubuntu systemd compatibility correction (unpublished)

One installed Ubuntu 24.04/systemd 255 unit-set assessment covered 276 regular
units: the former checker admitted 274 and refused uuidd's PrivateUsers boolean
and cloud-init-hotplugd's logical ExecStart continuation. Graph regression also
identified standard rfkill .device dependencies. These are handled generically,
not by service-name exceptions; standard resources are never changed or masked.

A PrivateUsers resource is classified as demonstrably unrelated only with a
known system-manager domain, systemd 255 boolean minimal-mapping semantics,
resolved non-root static User/Group and supplementary groups, disjoint
root/own/nobody UID mapping, matching kernel overflow IDs, protected executable
bytes without set-ID/file capabilities/privileged prefixes or shell wrappers,
and visible canonical resource paths with nonconflicting ownership. Strict
filesystem/home protection is required. Fresh NSS rechecks bind that evidence.
The proof is hashed with the unit/activation evidence, not emitted as diagnostics.

Full filesystem ownership/ACL, live process/mapping, source, contract, approval
and transaction checks still apply. Classification does not attest arbitrary
program behaviour and does not assume namespace creation succeeded. User alone
never establishes irrelevance. Opaque roots, dynamic/unknown identities,
unsupported namespace modes, capability escapes, missing paths or ambiguous
overrides remain refusals. User-manager/system-manager name collisions cannot
borrow the system-manager mapping rule.

Logical systemd continuations and comments use one shared reader for identity,
alias and activation checks. Device activation nodes remain in the graph.
Local installed-unit and collector tests are not complete host eligibility or
native retained PostgreSQL evidence. WSL without Docker, DMI identity and the
twelve disposable accounts cannot execute the complete production eligibility
ceremony. No admission requirement is bypassed to compensate.

## Template-origin provenance and aggregate regression

Filesystem unit records now retain the verified canonical source unit as well
as the observed concrete/alias name. DefaultInstance is validated against that
template origin, not silently ignored or required to occur on an uninstantiated
alias filename. Explicit instances remain independent of the installation
default; both activation paths are inspected. Invalid origins, unit-type changes,
malformed defaults and conflicting identities refuse.

The mandatory root Linux regression collects the complete available systemd
search-root set, enabled aliases, runtime/generated units and drop-ins, and
validates the aggregate relationship graph. Per-file compatibility results do
not replace this check. The regression is in the existing mandatory zero-skip
Linux test inventory; no new workflow or optional admission bypass is added.

## Unresolved systemd activation links (unpublished correction)

Production and aggregate collection share the same link classifier. A dangling
system-manager unit link is not a fragment and does not create an empty/fake unit
record. It is admissible only when protected root-owned link chains lead to
descriptor-validated absence, all manager search-path and template/alias fallback
candidates are absent, the manager has no loaded/active/followed unit or pending
job that can supply that name, and repeated observations agree.

Manager observation uses non-loading list-units/list-jobs and manager UnitPath,
not show/LoadUnit on absent names. This avoids creating not-found cache entries
as a side effect of evidence collection. Both link/absence proofs are rechecked
at the end of collection and hashed into the existing filesystem evidence.
Currently active targets can own stale .wants links: the missing dependency
itself must remain unresolvable and inactive. Existing alternate fragments,
masks, templates, pending jobs, loops, ownership errors, unreadable paths and
concurrent appearance refuse. User-manager/drop-in uncertainty is not treated
as inactive system-manager absence. No namespace or ownership check is relaxed.

This is a cooperative, race-aware present-state proof, not a guarantee that
trusted root cannot install or create a unit after the authorization boundary.
The full pre/post transaction inventory and ordinary guest/lifecycle checks
remain required. Missing/ambiguous manager evidence remains a refusal.
