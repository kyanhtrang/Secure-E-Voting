# Guarded local runtime: owned loopback PostgreSQL transport

Review base: `31b1aaae33640e97309472682770e5dd1e1693ec`, branch
`feat/guarded-local-runtime`. Implementation is uncommitted for human review.
Hosted execution of this correction is **NOT RUN**. Local VM, SSH, Docker,
PostgreSQL, migrations and deployment-key generation are **NOT RUN**.

## Confirmed failure and source evidence

Supplied Ubuntu Run #3 failed at `container_ra_inspect / policy_effective_ports`
after container creation and secret injection succeeded. The previous policy
required an effective Docker-published 127.0.0.1 mapping on an internal bridge.
That is a transport-model defect; a requested PortBinding is not connectivity.
[Moby's network code](https://github.com/moby/moby/blob/v28.5.2/daemon/network.go)
skips port-mapping options for an internal network.
[Docker's internal-network documentation](https://docs.docker.com/reference/cli/docker/network/create/#network-internal-mode---internal)
describes direct host-to-container communication without an external default route.
[The bridge driver's Join implementation](https://github.com/moby/moby/blob/v28.5.2/libnetwork/drivers/bridge/bridge_linux.go)
also deliberately skips SetGateway for internal networks. Consequently, the
container endpoint's Gateway is empty, while network IPAM identifies the host
bridge address. Both observations are explicitly modeled.

The code does not assume host reachability solely from those documents: a
bounded direct TCP probe to the fully inspected owned endpoint is mandatory
before any relay starts. An unreachable internal endpoint fails closed. Real
PostgreSQL authentication and identity/ACL checks then run through the relay.

## Topology and authority

```mermaid
flowchart LR
    W[Windows browser] -->|Pinned SSH: web ports only| S[Ubuntu loopback web and API services]
    C[Trusted deployment controller] -->|Creation IDs and live Docker inspection| N[Owned internal bridge]
    C -->|Private endpoint lease and pidfd supervision| R[Dedicated unprivileged RA relay]
    C -->|Private endpoint lease and pidfd supervision| V[Dedicated unprivileged Voting relay]
    S -->|127.0.0.1:55432 and restricted RA credentials| R
    S -->|127.0.0.1:55433 and restricted Voting credentials| V
    R -->|Inspected RA IP:5432| A[Owned RA PostgreSQL 18]
    V -->|Inspected Voting IP:5432| B[Owned Voting PostgreSQL 18]
    N --- A
    N --- B
```

The Linux controller alone has Docker and setup authority. Two additional
dedicated nologin accounts, `evote_relay_ra` and `evote_relay_voting`, have distinct
UID/GIDs and no Docker/sudo/adm membership. They receive no passwords, SQL
authority, custody payload, trust private keys or application configuration.
Supplementary groups are emptied. Each worker receives only an inherited,
already bound IPv4 listener, a private Unix lease channel and a bounded public
endpoint description over stdin. The stdlib-only worker runs Python with `-I -S`.
There is no proxy destination CLI, URL, DNS resolution or client-selected target.

Only `127.0.0.1:55432 -> inspected RA IPv4:5432` and
`127.0.0.1:55433 -> inspected Voting IPv4:5432` exist. Source bytes are copied
without SQL interpretation or payload logging. Neither a relay nor a listener
provides SQL privileges: existing separate runtime passwords, PostgreSQL SCRAM,
database identity, effective role and exact ACL checks remain mandatory.

## Readiness predicates: before and after

| Boundary | Previous assumption | Required now |
|---|---|---|
| Docker configured ports | Exact requested loopback PortBinding | `PortBindings` null/empty; `PublishAllPorts=false` |
| Docker effective ports | Exact published loopback mapping | Empty mapping or exposed `5432/tcp:null`; all published ports denied |
| Internal network | Name/labels/internal bridge | Same checks plus live network ID, exactly one container attachment, one private IPv4 subnet, matching endpoint in both Docker views, no foreign peers or IPv6 |
| Container identity | Exact creation ID, pin, labels, running state | All unchanged; additionally freeze endpoint ID/IP, start timestamp and container PID, repeat inspection |
| Storage | One approved persistent volume and exact secret tmpfs | Unchanged, including effective tmpfs mount and secret-file metadata probes |
| Transport | Docker publication inferred as usable | Direct owned-IP reachability, inherited exact loopback listener, owned socket inode, PID/start ticks/UID/boot identity and ready handshake |
| Every SQL connection | Container + DB/role/marker/ACL checks | All unchanged, with fresh endpoint/relay lease verification before connecting |

The checked-in [public plan](../deployment/evote-local-demo-plan.json) is now
version 2 with `transport.kind=owned-loopback-relay-v1`, no Docker publication,
and two fixed relay mappings. It remains review-only, execution_ready=false.
Identifiers are preserved; its source fingerprint includes both new modules and
the scoped workflow. Old plans/approvals fail rather than being silently upgraded.
Existing custody is bound to the exact approved plan: there is no automatic
rebinding or re-encryption of any prior vault. Human review is required for any
previously created state; no local deployment state was accessed here.

The separate root-owned runtime contract requires `relay_accounts`, exactly
`{"ra":[uid,gid],"voting":[uid,gid]}`. Accounts must match the dedicated names,
primary groups, nologin shells and /nonexistent or /var/empty homes and be
disjoint from all application UID/GIDs. No DSN or arbitrary destination field is
introduced. The documented inspect action still checks only guest/container
evidence; it does not claim transport or SQL readiness or start a relay.

## Lifecycle, recovery and failures

Each SQL-capable controller action separately confirms
`START OWNED DATABASE RELAYS <plan fingerprint>`. Relays start RA then Voting;
the existing application supervisor starts only after both are ready. The
controller holds its existing exclusive lock throughout. Apps stop first;
relays stop Voting then RA. Setup actions scope relays to that single command.
There is no detached proxy, automatic daemon adoption or process-list discovery.

The root-private append-only relay journal records process profile, boot ID,
PID/start ticks/UID, socket inode, endpoint digest and lifecycle events. Stop
requires a matching fresh process identity and signals only its retained pidfd.
No arbitrary PID kill, SIGKILL fallback or deletion exists in the local manager.
An unrecognized process/listener is refused for review. Partial startup closes
already owned children; an occupied listener remains untouched.
If lease EOF finishes the exact child between poll, /proc observation and pidfd
signalling, shutdown accepts only a confirmed Popen exit. A live identity
mismatch remains a refusal; it never authorizes signalling another process.

Every accepted TCP stream needs a fresh controller lease before forwarding any
bytes. The controller revalidates complete container/network evidence. A
heartbeat repeats that check every two seconds; lease exchanges have bounded
timeouts. EOF or failure stops the listener and active streams. This is bounded
failure detection, not instantaneous attestation. Maximum 32 active streams,
bounded buffers/connect/drain/idle/lifetime and half-close handling limit abuse.
Any lease timeout, cancellation, invalid reply or EOF permanently latches that
channel closed; a delayed OK cannot authorize a later stream. Recovery always
requires a fresh supervised worker and endpoint validation.
Relay crashes, changed IPs/endpoints, replacement containers, changed network
identity, container restarts (even with the same IP) or VM boot changes invalidate
the old lease. Restart requires a new inspection, probe, listener and process
identity. No state is adopted from an old journal.

After a controller crash, private-channel EOF makes workers close. Journals and
all persistent data remain; stale listeners/journals require operator inspection.
A VM restart invalidates the old boot-bound approval. Original keys, recovery
material, sessions, reservations, receipts, volumes and evidence are never
deleted or reset by local relay lifecycle operations. Restart within the same
approved plan reuses the existing custody and SQL state.

## Hosted gate and required evidence

The existing [dedicated workflow](../.github/workflows/guarded-local-runtime.yml)
remains Ubuntu 24.04, exact branch push plus manual dispatch, contents:read,
pinned Actions/tools and locked dependencies, with no artifacts or secrets.
It adds all existing frontend and five synthetic browser regressions. Native
CIRCL tests/build remain mandatory. Only the hosted coordinator runs through
sudo for child UID/GID dropping and pidfd supervision; it preserves four public
hosted-environment identifiers and supplies no credentials through arguments.
It does not fabricate local VM approval. The hosted stdlib-only relay child uses
the fixed, root-owned Ubuntu system `/usr/bin/python3` (3.12 on Ubuntu 24.04),
avoiding a writable runner toolcache. Backend/tests retain Python 3.11.9 and
all protocol implementations remain in their existing locked environments.

Expected sanitized success sequence:

```text
PASS guarded_local_runtime checkpoint=container_image
PASS guarded_local_runtime checkpoint=container_network
PASS guarded_local_runtime checkpoint=container_ra_created
PASS guarded_local_runtime checkpoint=container_ra_secret
PASS guarded_local_runtime checkpoint=container_voting_created
PASS guarded_local_runtime checkpoint=container_voting_secret
PASS guarded_local_runtime checkpoint=container_ra_inspect
PASS guarded_local_runtime checkpoint=container_voting_inspect
PASS guarded_local_runtime checkpoint=containers
PASS guarded_local_runtime checkpoint=relay
PASS guarded_local_runtime checkpoint=bootstrap
PASS guarded_local_runtime checkpoint=migrations
PASS guarded_local_runtime checkpoint=voters
PASS guarded_local_runtime checkpoint=runtime_acl
PASS guarded_local_runtime checkpoint=authentication
PASS guarded_local_runtime checkpoint=issuance
PASS guarded_local_runtime checkpoint=restart
PASS guarded_local_runtime checkpoint=denials
PASS guarded_local_runtime checkpoint=cleanup
```

Container/relay/restart/cleanup failures report only an allowlisted stage,
predicate and category; other SQL stages retain the bounded SQLSTATE allowlist.
For example `FAIL guarded_local_runtime stage=relay predicate=relay_listener
category=assertion_error`. Successful cleanup preserves the original failure
stage and nonzero result. A cleanup ownership refusal is itself a CI failure;
containers are not removed beneath a relay that cannot be safely stopped.

Live hosted assertions now require: rollback of a partially started RA relay
when Voting's listener is occupied; inode-verified loopback readiness; real
authentication and exact DB/owner/marker/PG18/role/ACL checks through both
relays; two voters and native blind issuance/recovery; a real RA container
restart with preserved volume invalidating the old endpoint; a verified-pidfd
worker crash and fresh relay restart; two durable reservations/issuances and
exact response recovery after restart; wrong-cluster passwords and database
names denied; unchanged direct-table and unrelated-role RPC denials. Only the
CI coordinator removes its own independently checked disposable resources.

## Validation and changed files

Executed on this combined checkout, using Python 3.11.9, Node 24.22.3/npm
11.19.1 and the existing locked dependencies:

| Validation | Actual result |
|---|---|
| `python -m pytest tests/ crypto_interop/ -q -rs` | **1306 passed, 2 skipped**, 24.27s; skips are existing Linux /proc listener and pidfd tests on Windows |
| New offline relay regression coverage | **67 tests passed** within the full suite; no real Docker/PostgreSQL/listener launch |
| `npm --prefix frontend test` | **167 passed**, 12 files |
| `npm --prefix frontend run build` | TypeScript and production build PASS |
| `npm --prefix crypto_interop run build` | PASS |
| `node --test crypto_interop/dist/pending_state.test.js` | **2 passed** |
| Existing authentication browser suite | **7 passed** |
| Existing voting browser suite | **7 passed** |
| Existing Admin browser suite | **4 passed** |
| Existing Tally browser suite | **2 passed** |
| Existing Board browser suite | **3 passed** |
| `pip check` and existing dependency verification entrypoint | PASS; rfc8785 0.1.4, psycopg/psycopg-binary 3.3.9, cryptography 50.0.2, FastAPI 0.162.4, Alembic 1.20.1, SQLAlchemy 2.1.8, Mako 1.4.3 |
| `npm ls --all --json`, both package trees | PASS; no lock changes |
| Python/JSON/YAML syntax and Bash `-n` | PASS: 188 Python, 8 JSON, 13 YAML, 86 workflow run bodies |
| Alembic graph inspection, without loading an execution environment | PASS: RA 15 revisions/head bf932d0f8702; Voting 6/head f8b31c2d970a |
| Stdlib-only public preflight (`python -I -S ... check`) | OFFLINE_VALIDATED_NOT_DEPLOYED; execution_ready=false |
| Changed-source secret/artifact/whitespace scan and manual token/key flow review | PASS; no secret-shaped contents, dependencies or binaries added |
| `git diff --check` | PASS |

The first frontend invocation selected an unrelated default Python missing
rfc8785. It was rerun successfully with EVOTE_TEST_PYTHON pointing to the
existing locked environment; no test or dependency was weakened. Browser tests
use their existing synthetic service fixtures and installed Edge Chromium;
they are not real PostgreSQL/CIRCL E2E evidence. The public official RFC fixture
used by crypto regression was verified against the existing pinned SHA-256.
The existing Vite warning about blindrsa-ts's optional Node crypto import and
browser NO_COLOR/FORCE_COLOR warnings remain non-failing and unchanged.

**Not executed:** native Go tests/build (Go is unavailable in this local
environment), actual Linux relay processes, Docker/SQL integration, the updated
hosted workflow and local Windows/Ubuntu VM/SSH deployment. The workflow still
requires pinned Go 1.25.14 module verification, native tests and runtime signer
build before the real database gate. No hosted PASS is claimed for this patch.
The next approved hosted push/manual run must supply that evidence. Existing
HEAD and both backup stashes remain unchanged; no commit/push/merge was performed.

Complete inventory:

- [Workflow](../.github/workflows/guarded-local-runtime.yml)
- [Public plan](../deployment/evote-local-demo-plan.json)
- [Policy](../deployment/local_demo_policy.py)
- [Live boundary](../deployment/local_runtime_boundary.py)
- [Container creation](../deployment/local_runtime_containers.py)
- [Relay supervisor — new](../deployment/local_runtime_relay.py)
- [Relay worker — new](../deployment/local_runtime_relay_worker.py)
- [Local controller](../scripts/local_demo_runtime.py)
- [Hosted coordinator](../scripts/guarded_local_runtime_ci.py)
- [Runtime regression fixtures](../tests/test_guarded_local_runtime.py)
- [Container policy regressions](../tests/test_guarded_local_runtime_containers.py)
- [Relay regressions — new](../tests/test_guarded_local_runtime_relay.py)
- [Offline policy fixtures](../tests/test_local_demo_policy.py)
- [Original runtime guide addendum](33-guarded-local-runtime.md)
- This review report — new.

No migration, role grant, SQL function, runtime SQL adapter, production launcher,
dependency lock, frozen cryptography or application/frontend behavior is changed.

## Threat assessment and deployment limits

| Threat | Control and remaining boundary |
|---|---|
| LAN access / arbitrary relay target | Fixed inherited IPv4 loopback socket; no target API; observed owned private endpoint and hardcoded 5432; no Docker ports or external/host network |
| Host DB or credential confusion | Generated fixed DB identities/markers, independent credentials, exact SQL checks, no PG environment/DSN fallback |
| Reused PID/container/IP or network replacement | Original container creation IDs; frozen endpoint/network/start evidence; fresh lease checks; pidfd and socket inode; restart must recollect |
| Privileged proxy compromise | Relay has no setup credentials, private keys, supplementary groups or Docker access; controller/root and Docker daemon remain trusted |
| Controller/worker crash or partial startup | EOF lease, bounded heartbeat and streams, reverse owned shutdown, refusal to kill/adopt unknown processes; preserved persistent state |
| Payload disclosure | No byte/query/exception logging or relay artifacts; workers necessarily handle encrypted transport payload/SCRAM in memory; root can inspect memory/network |
| Correlation or compromised VM | Timing/metadata remain visible to trusted VM root; relays do not add anonymity, TLS or hardware isolation |

PG connections intentionally retain the existing isolated-VM transport policy,
including sslmode=disable; this change does not claim TLS on the VM bridge.
Docker internal networking does not isolate PostgreSQL from trusted host root
or other internal peers; SQL credentials and ACLs remain essential. Windows
SSH pinning/ownership, absence of host shares/host-DB forwards, guest firewall,
host routing, Docker Engine behavior, process permissions and actual Ubuntu VM
reachability still need live independent evidence after approval. Hosted CI is
not a Windows/VM deployment result. No production security, coercion resistance
or full end-to-end verifiability is claimed. Stop for human review before any
deployment or hosted-run publication.
