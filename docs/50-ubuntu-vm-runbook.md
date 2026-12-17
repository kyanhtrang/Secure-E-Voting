# Ubuntu VM demonstration runbook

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

**Live prerequisite:** Vite currently launches against this immutable tree.
Confirm its config/dependency caches work without source writes. If it refuses,
stop and review an explicit cache/config-loader adaptation; do not chmod the
checkout or dependencies writable. Hosted frontend execution is not proof here.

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
