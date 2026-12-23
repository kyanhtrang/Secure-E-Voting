# Ubuntu VM demonstration runbook

**Managed generations:** execution provenance and reboot procedures are now in
[document 52](52-reviewed-runtime-corrections.md). Do not run the legacy helper
or manually edit boot approval on an enrolled generation; use the reviewed
isolated/cache-free managed launcher and explicit BOOT authorization.

Status: **preparation, not an executed deployment**. Commands below are future
operator procedures, not authorization to provision. Baseline:
`fd3b6f4927e9ae117622f1f35b0f8099fa764cd0`; this resume patch needs review and its
own approved source identity before installation. Reuse successful Ubuntu runs
50088140936 and 50088141056; do not rerun historical suites to prepare a VM.
The [controller](../scripts/local_demo_runtime.py) is the persistent local path;
the hosted CI coordinators are not deployment entrypoints.

## 1. Scope and prerequisites

Dedicated Ubuntu **24.04 x86-64** VM on KVM, Hyper-V, VirtualBox or VMware (the
collector accepts only kvm/microsoft/oracle/vmware). Suggested initial allocation:
4 vCPU, 8 GiB RAM, 40 GiB SSD; not a measured minimum. Use synthetic data only.
Record hypervisor/guest ownership, encrypted-disk/backup policy and capacity.
Disable host shares, clipboard/file integration, host DB forwards and SSH-agent
forwarding. Use host-only/NAT networking; no public application endpoint.

Application pins match CI: Python 3.11.9, Node 24.22.3 (npm 11.19.1 expected),
Go 1.25.14, Python/npm/Go locks and the exact PG18 image digest in the reviewed
public plan. Do not silently substitute unavailable versions. Docker Engine,
OpenSSH, kernel and Ubuntu package revisions were **not pinned by CI**. Record
and approve their exact apt versions/image release before executing this guide;
this is a remaining host reproducibility prerequisite, not an invented pin.

Future guest shell: Bash, root, umask 077, no inherited PG*/DOCKER_*/VITE_*/demo
variables; do not use sudo -E. Keep the operator console separate from runtime UIDs.
First inspect `/`, `/opt`, `/var`, `/var/lib` ownership/mounts; never globally chmod
a shared tools directory to bypass a refusal. Install into new dedicated paths.

```bash
umask 077
uname -m
cat /etc/os-release
systemd-detect-virt --vm
apt-get update
apt-cache policy docker.io openssh-server libpq5
# Set each to an exact version reviewed from this guest's package repository.
: "${DOCKER_DEB_VERSION:?review exact version}"
: "${OPENSSH_DEB_VERSION:?review exact version}"
: "${LIBPQ_DEB_VERSION:?review exact version}"
apt-get install --no-install-recommends \
  "docker.io=$DOCKER_DEB_VERSION" "openssh-server=$OPENSSH_DEB_VERSION" \
  "libpq5=$LIBPQ_DEB_VERSION" git ca-certificates curl xz-utils build-essential \
  libssl-dev zlib1g-dev libbz2-dev libreadline-dev libsqlite3-dev libffi-dev \
  liblzma-dev uuid-dev acl ufw
dpkg-query -W > /root/evote-host-packages.txt
systemctl enable --now docker ssh
```

Verify approved upstream archives **before** extracting them. Prepare a public
`SHA256SUMS.approved` from independently authenticated official Python, Node and
Go release information; do not trust checksums supplied only beside an untrusted
download. Expected archive names:
`Python-3.11.9.tar.xz`, `node-v24.22.3-linux-x64.tar.xz`,
`go1.25.14.linux-amd64.tar.gz`. No binary download hashes are invented here.

```bash
cd /root/evote-install-inputs
sha256sum -c SHA256SUMS.approved
install -d -m 0755 /opt/evote /opt/evote/bin /opt/evote/node /opt/evote/go
tar -xf Python-3.11.9.tar.xz
cd Python-3.11.9
./configure --prefix=/opt/evote/python --with-ensurepip=install
make -j2
make altinstall
cd ..
tar -xf node-v24.22.3-linux-x64.tar.xz -C /opt/evote/node --strip-components=1
tar -xf go1.25.14.linux-amd64.tar.gz -C /opt/evote/go --strip-components=1
export PATH=/opt/evote/node/bin:/opt/evote/go/bin:/usr/bin:/bin
/opt/evote/python/bin/python3.11 --version
node --version
npm --version
go version
```

Install the **reviewed patch revision**, not the old baseline without resume.
Use a root-owned clone with no private deploy key left inside it; teammate
repository access uses individual authentication. Do not copy a personal checkout,
.env, vault, browser state or credentials into the installation.

```bash
: "${REVIEWED_SHA:?set approved full patched commit SHA}"
git clone --branch feat/guarded-local-runtime \
  https://github.com/kyanhtrang/Secure-E-Voting.git /opt/evote/app
cd /opt/evote/app
git checkout --detach "$REVIEWED_SHA"
test "$(git rev-parse HEAD)" = "$REVIEWED_SHA"
/opt/evote/python/bin/python3.11 -m venv --copies /opt/evote/venv
/opt/evote/venv/bin/python -m pip install --no-deps -r backend/voting/requirements.lock.txt
/opt/evote/venv/bin/python -m pip check
npm --prefix frontend ci --ignore-scripts
npm --prefix crypto_interop ci --ignore-scripts
npm --prefix crypto_interop run build
cd crypto_interop/signer
GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOWORK=off go mod download
go mod verify
GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOWORK=off \
  go build -o /opt/evote/bin/ra-credential-signer ./cmd/ra-credential-signer
cd /opt/evote/app
# These are public code/toolchain trees only, never custody or evidence paths.
# umask 077 makes newly installed directories private until this explicit step.
chmod -R a+rX,go-w /opt/evote/app /opt/evote/python /opt/evote/venv \
  /opt/evote/node /opt/evote/bin
```

Runtime Python is `/opt/evote/venv/bin/python` (copied executable), as in
the template. Root owns all code, dependencies and ancestors;
services require read/traverse/execute but **no write permission**. Review modes
with `namei -l`, `find /opt/evote -xdev -perm /022 -ls`, and per-UID import and
signer execution probes. Do not include group-writable Go download caches in the
application tree. No runtime UID joins docker/sudo/adm.

The guarded frontend now uses Vite's **experimental runner config loader**
(supported by pinned Vite 8.3.8), rather than bundling config to a file beside
the immutable TypeScript config. Do not upgrade Vite without rerunning the real
non-root frontend regression. Dependency optimization still writes generated
browser modules: provision the private per-service caches below. No server
config/executable is loaded from shared writable storage.

## 2. Identities and directories

```bash
for service in voting admin tally publisher board ra_a ra_b web_admin web_a web_b relay_ra relay_voting; do
  useradd --system --user-group --no-create-home --home-dir /nonexistent \
    --shell /usr/sbin/nologin "evote_$service"
  id "evote_$service"
done
install -d -o root -g root -m 0755 /var/lib/evote
install -d -o root -g root -m 0700 /var/lib/evote/review /var/lib/evote/registry
install -d -o evote_tally -g evote_tally -m 0700 /var/lib/evote/tally-evidence
install -d -o root -g evote_publisher -m 0750 /var/lib/evote/publisher-evidence
```

Custody directory must **not exist** before initialization. It must be outside
Git and named `evote-local-<profile UUID without hyphens>`. Do not create
`/run/evote-no-docker-credentials`: the controller requires that path absent.
The controller uses a fixed local Docker socket, never an ambient Docker context.

After the plan's profile UUID is known, provision caches using its exact profile
hex and the **existing** service accounts; never provision from an unreviewed
arbitrary path. Run this only on the approved guest, not during assessment:

```bash
cd /opt/evote/app
profile_hex=$(/opt/evote/venv/bin/python -c 'import json; from uuid import UUID; p=json.load(open("/var/lib/evote/review/evote-local-demo-plan.json")); print(UUID(p["identifiers"]["profile"]).hex)')
cache_parent=/var/cache/evote-local-$profile_hex
# Refuse existing/symlink paths; inspect an existing installation instead of
# silently changing its owner or adopting old state.
test ! -e "$cache_parent" && test ! -L "$cache_parent"
install -d -o root -g root -m 0755 "$cache_parent"
for service in web_admin web_a web_b; do
  install -d -o "evote_$service" -g "evote_$service" -m 0700 "$cache_parent/$service"
done
namei -l "$cache_parent/web_admin"
```

Each frontend validates every ancestor using no-follow directory descriptors,
requires root-owned non-writable ancestors and its own UID/GID 0700 leaf, then
creates a fresh 0700 `run-<random>` cache. The three identities cannot read/write
one another's cache. Config/public pins remain in the existing private pipe and
allowlisted environment; no DB credentials or private keys enter these caches.
`HOME=/nonexistent` is explicit, not inherited from the operator.

Caches are retained on stop/failure and never automatically reused or recursively
deleted by the root controller. They are disposable performance artifacts, not
election recovery state; monitor disk use. For later cleanup, first stop owned
frontends and independently review exact per-run paths and ownership. Do not
use root recursive glob cleanup or add caches to the source tree. Cache paths
are fixed from profile/service; the runtime contract has **no new field**.

## 3. Public plan and runtime contract

```bash
cd /opt/evote/app
/opt/evote/venv/bin/python -I -S scripts/local_demo_preflight.py new \
  > /var/lib/evote/review/evote-local-demo-plan.json
/opt/evote/venv/bin/python -I -S scripts/local_demo_preflight.py check \
  --public-plan /var/lib/evote/review/evote-local-demo-plan.json
cp deployment/evote-local-runtime.template.json /var/lib/evote/review/evote-local-runtime.json
cat /etc/machine-id
cat /sys/class/dmi/id/product_uuid
cat /proc/sys/kernel/random/boot_id
sha256sum /opt/evote/venv/bin/python /opt/evote/node/bin/node /opt/evote/bin/ra-credential-signer
```

The [template](../deployment/evote-local-runtime.template.json) is deliberately
invalid: zero UIDs and placeholder identities/digests. Replace every placeholder
with independently reviewed observations; `accounts` has ten distinct UID/GID
pairs and `relay_accounts` has two additional distinct pairs from `id`.
Use the printed plan digest, original profile, live machine/product/boot IDs,
absolute paths and executable hashes. Keep container IDs null only until creation;
then record the exact 64-hex IDs returned by this controller, not names or adopted
resources. Keep contract and parents root-owned, not group/world writable.
Both public JSON files contain **no passwords, verifier digests, private keys or DSNs**.

The checked-in plan remains an offline example: never flip `execution_ready`.
Do not use its historic base field as the deployment SHA: separately retain the
approved source SHA and computed source/plan digests. Vault encryption binds the
exact plan; later code/plan changes require a reviewed upgrade, not regeneration.

## 4. Network, SSH and firewall

Only TCP22 may bind outside loopback. Observe `ss -lntup`, `ufw status verbose`,
`iptables -S`, `iptables -S DOCKER-USER` and `ip6tables -S`; verify from the host
that application/DB ports are unreachable. Docker has no published ports;
do not assume UFW alone filters Docker forwarding. Inspect guest NAT/forwarding.
The guest collector checks TCP, not every UDP/hypervisor exposure.
Its TCP allowlist is exactly 22, 5173-5175, 55432-55433, 8000-8003 and
8005-8007. Stock guest DNS stubs or other services (including loopback TCP53)
can cause refusal. Review a working DNS/service configuration before approval;
do not disable services blindly or weaken the collector to force startup.

From a hypervisor console, record the SSH host fingerprint:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
# Substitute the actual presenter source CIDR before applying rules.
: "${PRESENTER_CIDR:?review host source CIDR}"
ufw default deny incoming
ufw default allow outgoing
ufw allow from "$PRESENTER_CIDR" to any port 22 proto tcp
ufw enable
ss -lntup
```

Use an individually managed operator SSH account and a newly dedicated client
key. Review sshd password/root-login policy; service accounts remain nologin.
Restrict that key's local forwarding destinations to 127.0.0.1:5173/5174/5175,
disable agent/X11/remote forwarding and tunnel devices. Do not grant service
UIDs operator sudo. Operator root use is separately trusted administration.

On Windows create dedicated key/known_hosts files outside the repository, protect
their ACLs and verify the host key against the **console** fingerprint. A scanned
key alone is not authentication. Then use the existing `ssh_arguments` builder
or the equivalent PowerShell command (replace explicit paths/host/user):

```powershell
ssh.exe -F none -N -T -i C:/DemoSSH/id_ed25519 `
  -o IdentitiesOnly=yes -o IdentityAgent=none -o ForwardAgent=no `
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile=C:/DemoSSH/known_hosts `
  -o GlobalKnownHostsFile=none -o ExitOnForwardFailure=yes `
  -o ClearAllForwardings=no -o PermitLocalCommand=no `
  -o ProxyCommand=none -o ProxyJump=none `
  -L 127.0.0.1:5173:127.0.0.1:5173 `
  -L 127.0.0.1:5174:127.0.0.1:5174 `
  -L 127.0.0.1:5175:127.0.0.1:5175 operator@DEMO-VM
```

**No HTTPS/TLS/mTLS exists in this profile.** SSH encrypts Windows-to-VM traffic;
browser-to-Windows-loopback HTTP, guest HTTP and DB bridge/relay traffic are not
TLS. Trusted Windows/VM root can observe memory and traffic. Do not expose Vite,
API or PostgreSQL ports publicly or claim SSH satisfies a mandatory TLS rubric.

## 5. Initialization and demonstration

In an attended durable guest console, define this shell helper (implemented CLI):

```bash
cd /opt/evote/app
evote() {
  /opt/evote/venv/bin/python scripts/local_demo_runtime.py "$1" \
    --public-plan /var/lib/evote/review/evote-local-demo-plan.json \
    --public-runtime /var/lib/evote/review/evote-local-runtime.json
}
evote generate-keys
evote export-public-pins
evote create-containers
# Manually review creation journal and insert the two returned IDs in contract.
evote inspect
evote bootstrap-ra
evote bootstrap-voting
evote migrate-ra
evote migrate-voting
evote install-voters
evote install-operators
evote run
```

Every mutation has an exact plan-bound interactive confirmation. Custody and
four distinct synthetic passwords are entered through non-echoing prompts, never
argv/env/files in Git. Keep the custody passphrase separately from encrypted
backups. Distribute exported **public** pins independently of Board; runtime
registry exports are 0600, so copy only those public files via a reviewed channel.

Open Admin at http://127.0.0.1:5173; create two candidates and finalize using the
synthetic-local keyset. Save the actual signed bundle outside Git as an absolute
`local-election-bundle.json`. Enter that path, choose `initialize` for first
DRAFT/FROZEN binding and confirm eligibility setup. Use Admin to OPEN/reconcile.
Use separate Windows browser profiles at ports 5174 and 5175 to authenticate,
issue and cast A/B votes; preserve each encrypted pending state and receipt.
Close/reconcile; use Tally UI to obtain A=1/B=1; enter `sync-evidence` at the
controller prompt. Publish through confirmed Admin UI. Verify the public package
and both receipts using independently installed pins, without an Admin session.

## 6. Stop, resume and reboot

Enter `stop` at the running controller prompt (not a CLI action), or interrupt it.
The controller stops owned applications in reverse order, then relays. Check
listeners and journal; unknown/slow processes are preserved, never SIGKILLed or
adopted. Only after application/relay listeners disappear:

```bash
evote stop-containers
# Later, with same retained state and current reviewed boot:
evote start-containers
evote inspect
evote run
```

Supply the **same bundle** and choose `resume`. No eligibility grant occurs on
resume. DRAFT/FROZEN requires already eligible voters; OPEN requires matching
enabled RA policy and ready control state. CLOSED/TALLIED/PUBLISHED requires
closed publication, disabled issuance and matching Voting phase/acknowledgement;
only core services start, not RA/voter workers. Terminal evidence uses existing
snapshot/report/publication verification. No lifecycle transitions are performed.
Missing eligibility, partial OPEN/CLOSE or conflicting configuration is refused.
On a new run, use existing authorized Admin reconciliation while core UI waits
for the bundle, then submit that bundle; do not update SQL or flip readiness flags manually.

After reboot: independently review the same VM and exposure again, collect the
new boot ID, and update **only the boot-bound public runtime approval** after
review. Preserve plan/profile, machine/product identity, keys, container IDs,
volumes and evidence. Restart containers explicitly; recreate fresh relay leases.
Do not regenerate a plan/vault to make reboot checks pass. Unexpected machine,
container or source identity requires separate recovery review.

## 7. Coordinated backup/restore (manual, live rehearsal required)

No backup/restore CLI is implemented. Before demonstration, rehearse on an
isolated recovery copy, never against unrelated resources:

1. Quiesce all operators and browsers; retain per-voter encrypted pending state
   and receipts. Stop controller and both owned containers, verify shutdown.
2. With guest powered off, make a consistent encrypted hypervisor backup of
   **all guest disks together**, including Docker named volumes and `/var/lib/evote`.
   Preserve the approved installed source/toolchain and public trust pins too.
   Store the custody passphrase separately; restrict backup access and retention.
3. Record backup time, source SHA/digests, both exact container/network/volume
   identities, manifest/election identity and hashes of retained files. Do not
   dump process environments or private payloads into the public record.
4. Restore the complete disk set with networking disconnected; original VM must
   stay off. Prevent split-brain and duplicated voter/browser access. Independently
   review restored machine/product/boot IDs and disk/volume/container ownership.
5. If hypervisor restoration changes machine/product/container identity, **stop**:
   automatic rebinding/adoption is unsupported. Review a dedicated identity
   recovery ceremony before bringing it online. A new boot alone uses step 6.
6. Run inspect/resume and independent evidence verification. Compare retained
   ballot/issuance counts and original fingerprints before reconnecting clients.
   A stale snapshot can lose later accepted ballots/issuance tombstones: never
   resume an OPEN election from a rollback backup without reconciling all later
   activity. Uncertain rollback means halt, not reissue or reopen.

Do not regenerate keys, reset eligibility, run bootstrap on retained DBs, remove
volumes, prune Docker or separately restore just one database. Lost/corrupt keys,
missing evidence and ambiguous history fail closed. Reproduction on a teammate's
new VM is a **new synthetic profile** with their own secrets, not shared custody.

## 8. Acceptance and remaining verification

- [ ] Approved source/toolchain/host package versions, ownership and per-UID
  imports/execution; root-owned Vite startup works without writable code.
- [ ] No host shares/DB forwards/agent; independently pinned SSH, Windows ACLs,
  guest IPv4/IPv6/UDP and host firewall verified; external API/DB probes denied.
- [ ] Exact containers, PG18 image, persistent volumes, markers/owners and live
  role ACL checks; applications have no Docker/setup credentials.
- [ ] Complete two-voter election through independent PUBLISHED verification;
  unauthorized/cross-voter actions, duplicate ballot and tampered pins rejected.
- [ ] Graceful restart at OPEN, CLOSED, TALLIED and PUBLISHED preserves identities,
  credentials, receipts, tombstones and evidence; no closed issuance/reopening.
- [ ] Missing/changed manifest, wrong phase/RA readiness or policy fails closed;
  existing Admin reconciliation restores only valid interrupted transitions.
- [ ] VM reboot/reapproval, coordinated backup restoration and no split-brain
  demonstrated; original Tally/recovery keys and historical public pins retained.
- [ ] Stop leaves no owned app/relay listeners and preserves custody/DB/evidence.

Implemented source and focused offline tests are not live VM proof. Host package
pin selection, installation, immutable frontend compatibility, SSH/firewall,
actual PostgreSQL resume locking/evidence queries, reboot and restoration remain
live prerequisites. No new CI success is claimed by this document.

## Preparation validation

Focused Windows regressions: **353 passed, 2 existing Linux-only skips** across
resume, guarded composition, policy/lifecycle and Board verification tests.
The first collection attempt lacked libpq on PATH; the existing PostgreSQL18
client path plus PSYCOPG_IMPL=python resolved it without installation or SQL.
Offline public-plan preflight passed with execution_ready=false; whitespace
checks passed. Only the example's source digest changed; identifiers were retained.
No VM/SSH/database execution, deployment-secret generation, commit or push was
performed. Existing reports, both stashes, main and the verified SHA were retained.

## 9. Incremental upgrade of the existing 489af91 deployment

**Do not execute this section automatically.** The actual VMware evidence at
489af915698a0a2bd82c29ce836cd6f76ef383c6 establishes the config-bundle EACCES,
clean shutdown and retained PostgreSQL containers. Runner-only startup additionally
reproduced dependency-cache EACCES in an isolated Linux test: even index and main
module HTTP200 did not establish a usable frontend.

1. Keep the original checkout/toolchain, public plan/runtime contract, encrypted
   custody, public pins, creation/process journals and evidence unchanged. Record
   hashes and make a coordinated offline backup as above. Use the old controller
   to stop applications/relays if running. The two PostgreSQL containers can stay
   running; no bootstrap/migration/account recreation is required.
2. Stage the reviewed patch separately, using existing root-owned dependencies
   rebuilt from the **unchanged** locks for the target OS. No application package,
   Node, npm or Vite version changes are required. Avoid modifying the old checkout
   in place; it is the rollback execution tree. Example staging commands:

```bash
: "${REVIEWED_FIX_SHA:?set full reviewed published fix SHA; do not use 489af91}"
git clone --branch feat/guarded-local-runtime \
  https://github.com/kyanhtrang/Secure-E-Voting.git /opt/evote/app-next
git -C /opt/evote/app-next checkout --detach "$REVIEWED_FIX_SHA"
cd /opt/evote/app-next
PATH=/opt/evote/node/bin:/usr/bin:/bin /opt/evote/node/bin/npm \
  --prefix frontend ci --ignore-scripts
chmod -R a+rX,go-w /opt/evote/app-next
# Provision the three caches from section 2 using the ORIGINAL plan/profile.
# Do not run the patched controller with the old plan yet.
```

3. **Compatibility gate:** runtime JSON schema and UID/GID, executable digest,
   container IDs and evidence paths remain unchanged. The public plan's source
   fingerprint **must change** because worker/supervisor/policy and the new JS
   launcher changed. Merely copying the new example plan creates the wrong
   profile. Editing only the old source_digest still changes the plan digest,
   invalidates runtime approval and makes the existing encrypted custody's
   authenticated plan binding fail. The bounded transition implementation in
   [document 51](51-source-only-transition.md) requires independent review and
   separate guest authorization. Do not bypass validation, regenerate custody,
   keys or a deployment profile to force an upgrade.
4. Therefore staging/cache provisioning is safe, but **activation on this retained
   deployment is BLOCKED pending a separately authorized, reviewed plan/vault
   transition preserving the identical payload/keys and original rollback vault**.
   The subsequent transition implementation is for local synthetic validation;
   no real custody transition or guest activation has been performed. Do not provide
   credentials/passphrases to an agent. After such a ceremony, reapprove the new
   plan digest in the runtime contract; retain all other observed identities.
5. Only after that gate, use the reviewed patched tree's controller with the
   reviewed transitioned plan/contract. Inspect first, then run; initial deployment
   has no election yet, so finalize and initialize exactly once. Existing elections
   use their original signed bundle and `resume`. Require all frontend READY
   frames after index, main/app/CSS and actual optimized dependency probes.
   Confirm the new `frontend=<category>` diagnostic if refused. Re-run the real
   election/stop checklist; do not infer VMware success from WSL tests.

Rollback: stop owned patched frontends/apps/relays before switching execution
trees; do not stop/remove PostgreSQL unless separately intended. Retain all DB,
custody and evidence state. While activation is blocked, rollback simply means
continue using the untouched 489af91 tree and its original plan/runtime/vault;
its frontend startup defect remains. If a later approved transition occurs,
restore its matched old tree + old plan/approval + original vault together, and
re-review the current boot identity. Do not roll back DBs, keys, eligibility or
ballot/tombstone/evidence files just to roll back software. No destructive cache
cleanup is needed for rollback.

### Frontend fix validation boundary

Real Linux coverage is opt-in via `EVOTE_FRONTEND_LINUX_NODE` and root execution
in an isolated root-owned checkout with locked **Linux** dependencies. Example:

```bash
EVOTE_FRONTEND_LINUX_NODE=/opt/evote/node/bin/node \
  /opt/evote/venv/bin/python -m pytest tests/test_guarded_frontend_startup.py -q
```

Run this only in an isolated test installation: the tests use unused numeric
UID/GIDs 61001-61004 and freshly generated test profile/cache paths; they refuse
existing UID entries, never use existing VM accounts/custody or touch SQL. They
exercise actual non-root worker+Vite startup, optimized imports, CSS/app/main,
Host denial, security headers, cross-UID denial, no source writes, no-follow
cache refusals and graceful shutdown. Mocked diagnostics tests are separate.
The pinned runner feature is experimental; successful config loading alone is
not acceptance. Actual VMware upgrade, custody transition, browser interaction,
complete election and reboot/restore for this patch remain **NOT RUN**.

Recorded frontend-fix checks (not a VMware deployment claim):

| Check | Result |
|---|---|
| Runner-only cold-cache reproduction under non-root on immutable Linux tree | Expected EACCES reproduced; regression PASS |
| Focused Linux suite, including three real service UID/GID startup cases, cold-cache reproduction and seven cache-path refusals | 19 PASS, zero skips |
| Windows relevant runtime/resume/policy/lifecycle/composition regressions | 393 PASS, 14 platform/opt-in skips (before adding the final Linux-only reproduction case) |
| Locked frontend unit/component/crypto/proxy regressions | 167 PASS |
| TypeScript check and production build | PASS; existing blindrsa crypto-externalization notice unchanged |
| Offline public plan and whitespace checks | PASS, execution_ready=false |
| Patched VMware run, custody transition, complete election/reboot/restore; new hosted CI | NOT RUN |

Linux checks used an isolated existing Ubuntu24.04 WSL2 environment, Node24.22.3,
npm11.19.1, Vite8.3.8, Python3.12.3 and locked Linux application dependencies.
Workers/Node ran as three distinct unused non-root numeric UID/GIDs with empty
supplementary groups; source was root-owned and non-writable to each. The test
identities have no passwd entries, unlike the VM service accounts; an explicit
HOME=/nonexistent avoids Node home lookup errors without giving a writable home.
No actual VM credentials, custody, database or account was used. Test setup
ownership/public-fixture errors were corrected before the successful run; they
were not additional VMware defects. Existing production source permissions were
not relaxed, dependency locks were not changed and no changes were pushed.

## Enrolled deployments: bounded Voting UID remediation (unpublished extension)

This section supersedes standalone lifecycle examples **after enrollment**. It is
not guest authorization. Preserve the original installation; do not invoke an
archived standalone controller to work around a managed refusal.

After independent code/release/guest approval, use the document52 `transition`
wrapper and its externally approved bootstrap/tool digests:

- `transition start-containers`: database-only startup of the selected retained
  resources. It requires current approval, no pending identity transaction, a
  stopped owned pair and quiescent applications. It does not authorize apps or
  certify PostgreSQL crash recovery. Unknown startup outcomes are retained.
- `transition run`: requires both live verified databases and disjoint mapped
  runtime identities before launching applications or relays.
- `transition stop-containers`: retains the selected controller's confirmations
  and resource checks, without requiring successful application isolation. Thus
  a successful DB start followed by a refused run still has a managed stop path.
  Existing partial-start state checks are unchanged: report a refusal, preserve
  both resources and independently review, never recreate or broadly kill.

Both lifecycle children inherit the same generation gate. The parent holds no
controller.lock while the child acquires it. Normal stop is unavailable during an
identity barrier; the identity procedure requires databases stopped before arming.
If an external actor starts databases during that interval, halt for independent
recovery review. There is no emergency standalone or stale-approval bypass.

### Identity ceremony (separate authorization for every step)

1. Verify backups and isolated restore viability; cold checksums alone are not a
   restore test or protection against losing the same physical disk.
2. Verify clean historical and corrected source exports, executable paths and
   all independent manifests. Enroll-stale/BOOT using document52, while stopped.
3. Independently choose a candidate UID, then prepare a root-owned mode0600
   review JSON outside the generation store. Do not select an arbitrary large
   number, manually edit the runtime contract or reuse the inactive example.
4. Start `transition identity --new-uid APPROVED_UID --identity-review REVIEW_FILE`.
   Review and authorize IDENTITY_BEGIN. The coordinator persists a barrier and
   waits with both locks held. Record the transaction ID from the public request.
5. Only after that durable acknowledgement, use a separately approved operator
   console and the reviewed installed account tool for the exact UID-only change
   of evote_voting. No group, shell, home, membership, ownership or account reset
   is allowed. The coordinator never executes the account tool.
6. Return to the held console. It independently verifies the result. Review and
   authorize IDENTITY_COMMIT; do not override any refusal. Plan bytes and custody
   ciphertext are copied exactly, without decryption or rewrapping.
7. Only then separately authorize source prepare/activate, database recovery,
   live identity verification, application launch and retained election resume.

The review JSON has exactly `ack`, `mounts`, `procedure`, `scope`. `ack` must equal
`REVIEWED dedicated Ubuntu host; complete mount/resource inventory; no unmanaged Voting resources`.
`mounts` is SHA256 of exact current /proc/self/mountinfo bytes. `procedure` is
SHA256 of canonical JSON `{version:1,binary:SHA256(usermod bytes),argv:["/usr/sbin/usermod","--uid","DECIMAL_APPROVED_UID","evote_voting"]}`.
The scope array, in order, is `["local-nss","all-visible-filesystem-metadata-acls","proc-identities","systemd-cron","no-opaque-account-resources"]`.
These are review inputs, not an automatically generated approval.

Supported inventory is dedicated Ubuntu, files/systemd NSS, visible supported
local mounts, ownership/ACL metadata, process identities/mappings and systemd/cron
account references. /proc ownership is assessed through process observations.
Opaque UID references, unmanaged resources, additional NSS backends, inaccessible
metadata, changing mounts/resources and exhausted scan budgets refuse. A digest
of an incomplete inventory is not completeness evidence. An independent host
review must establish that no unsupported resource category is present.

No application-file transfer is supported. Existing old-UID objects are permitted
only within verified pinned PostgreSQL storage/image domains; never chown them.
The candidate must have no filesystem owner/ACL references. Home, mail, user cron
and linger state must be absent. Native usermod can change home-file ownership;
this is why a present home is a refusal, not an automatic repair opportunity.

Stopped userns-remapped containers do not supply a live map in this version and
identity authorization refuses them. The DB-only startup path remains available
with valid ordinary approval for separately authorized observation/recovery.
No assumption is made from PG_VERSION ownership, image metadata or old snapshots.

UID-indexed lastlog/faillog files and Voting faillock state are unsupported in
this bounded version: their presence refuses before the operator step. Do not
remove, truncate or relocate them to satisfy the check. Review a separate
resource-preserving extension if present; this implementation does not claim
that every Ubuntu installation is eligible for UID remediation.
Nonempty passwd ACLs, active/persisted nscd passwd caches and a Voting
AccountsService record are likewise unsupported. Do not remove them to pass.
