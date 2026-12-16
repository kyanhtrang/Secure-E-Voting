"""Hosted-only application execution closure and private, role-scoped children.

This is not a VM approval adapter. No Docker, SQL setup, secrets or private state
are copied into the public execution closure. Runtime code uses create_app and
the original guarded connection factory, through a private boundary broker.
"""
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import queue
import signal
import socket
import stat
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from deployment.local_demo_policy import SOURCE_FILES, SERVICES, ReviewRefused, require, safe_environment, validate_plan
from deployment.hosted_relay_source import identity
from deployment.local_runtime_processes import BoundaryClient, Supervisor, observe
from deployment.local_runtime_worker import ReadyServer, validate_configuration

SLOTS = {name: name for name in ('admin','voting','tally','publisher','board','ra_a','ra_b')}
SLOTS.update(admin_transitions='admin', admin_outsider='admin', tally_wrong='tally')


class LifecycleFailure(ReviewRefused):
    """Retain original failures privately; diagnostics must never stringify them."""
    def __init__(self, failures, *, preserve_resources=False):
        super().__init__('LIFECYCLE')
        self.failures = tuple(failures)
        self.preserve_resources = preserve_resources


class Transcript:
    """One reader per private child pipe. At most 24 protocol bytes + one probe."""
    def __init__(self, stream):
        self.frames = queue.Queue(maxsize=4)
        self.lock = threading.Lock()
        self.phase = 0
        self.reader = threading.Thread(target=self.read, args=(stream,), daemon=True)
        self.reader.start()

    def read(self, stream):
        try:
            for index, expected in enumerate((b'READY\n', b'STOPPING\n', b'STOPPED\n')):
                frame = stream.readline(len(expected))
                with self.lock:
                    require(self.phase == index and frame == expected, 'LIFECYCLE')
                self.frames.put_nowait(frame)
            # A single byte rejects even an unterminated suffix. Only a real
            # zero-length read proves EOF; exceptions are distinct failures.
            require(stream.read(1) == b'', 'LIFECYCLE')
            self.frames.put_nowait(b'')
        except Exception as error:
            self.frames.put_nowait(error)

    def get(self, *, timeout):
        frame = self.frames.get(timeout=timeout)
        if isinstance(frame, Exception): raise frame
        return frame

    def request(self, phase, action):
        with self.lock:
            require(self.phase == phase-1, 'LIFECYCLE')
            action()
            self.phase = phase


def shutdown(process, pidfd, ref, responses, *, ready=True):
    # A private request/ack is necessary: poll()+SIGTERM+returncode alone cannot
    # distinguish a clean premature exit racing with delivery of the signal.
    require(process.poll() is None, 'LIFECYCLE')
    require(observe(ref.profile,ref.service,process.pid) == ref, 'OWNERSHIP')
    require(process.poll() is None, 'LIFECYCLE')
    def stop():
        process.stdin.write(b'STOP\n'); process.stdin.flush()
    responses.request(1, stop)
    frame = responses.get(timeout=25)
    if not ready and frame == b'READY\n': frame = responses.get(timeout=25)
    require(frame == b'STOPPING\n' and process.poll() is None, 'LIFECYCLE')
    require(observe(ref.profile,ref.service,process.pid) == ref, 'OWNERSHIP')
    responses.request(2, lambda: signal.pidfd_send_signal(pidfd,signal.SIGTERM))
    require(process.wait(timeout=25) == 0, 'LIFECYCLE')
    deadline = time.monotonic()+5
    for expected in (b'STOPPED\n', b''):
        require(responses.get(timeout=max(0,deadline-time.monotonic())) == expected, 'LIFECYCLE')


def public_sources(tracked):
    """Git paths are public source inputs, never arbitrary recursive user files."""
    sources = {ROOT / name for name in SOURCE_FILES}
    for name in tracked:
        path = Path(name)
        require(not path.is_absolute() and not name.startswith('/') and '..' not in path.parts
            and ':' not in name and '\\' not in name, 'SOURCE')
        if name.endswith('.py') and name.split('/')[0] in {'backend','deployment','scripts','migrations','crypto_interop'}:
            sources.add(ROOT/path)
    return sources


def launch_configuration(slot, config):
    """Refuse extra capabilities BEFORE sending any bytes to a service UID."""
    require(slot in SLOTS and type(config) is dict, 'CONFIG')
    service = SLOTS[slot]
    extra = ({'signer','signer_digest','election_bundle'} if service in {'ra_a','ra_b'} else
        {'evidence_directory'} if service in {'tally','publisher'} else set())
    if slot == 'admin_transitions': extra = {'election_bundle'}
    if slot == 'admin_outsider': extra = extra | {'test_principal'}
    require(set(config) == {'service','plan','package'}|extra and config['service'] == service, 'ASSET_BOUNDARY')
    validate_plan(config['plan'])
    from deployment.local_runtime_apps import validate_package
    validate_package(service,config['package'])
    if slot == 'admin_outsider':
        from uuid import UUID
        identity = config['test_principal']
        require(str(UUID(identity)) == identity and identity != config['plan']['identifiers']['admin'], 'IDENTITY')
    return service


def authorize():
    from scripts.voting_postgres_ci import require_ci
    require_ci()
    require(sys.platform == 'linux' and os.geteuid() == 0, 'OWNERSHIP')
    safe_environment()


class ExecutionClosure:
    """Exact root-owned public files outside runner home; no recursive removal."""
    def __init__(self, plan, signer):
        authorize(); validate_plan(plan)
        parent = Path('/opt')
        require(parent.stat().st_uid == 0 and not parent.stat().st_mode & 0o022, 'OWNERSHIP')
        require(not os.statvfs(parent).f_flag & os.ST_NOEXEC, 'SOURCE')
        self.root = Path(tempfile.mkdtemp(prefix='evote-election-code-', dir=parent))
        self.records, self.digests, self.closed = {self.root: identity(self.root)}, {}, False
        try:
            # Only public program files: explicitly bound policy inputs and Python
            # modules in these four source trees. Never copy arbitrary checkout
            # contents, .git, .env, reports, custody, evidence or a user home.
            # The root controller reads the runner-owned checkout. Trust only
            # this already source-bound path for this one Git read, never '*'.
            tracked = subprocess.run(['git','-c','safe.directory='+str(ROOT),'ls-files','-z'],
                cwd=ROOT,capture_output=True,check=True).stdout.decode().split('\0')
            for source in sorted(public_sources(tracked)):
                self.copy(source, self.root/'source'/source.relative_to(ROOT))
            validate_plan(plan)
            # A relocatable copy of the pinned public Python runtime, stdlib,
            # locked installed packages and native signer; no inherited PYTHONPATH.
            self.copy(Path(sys.executable).resolve(), self.root/'python/bin/python3', executable=True)
            stdlib = Path(sysconfig.get_path('stdlib'))
            self.tree(stdlib, self.root/'python/lib/python3.11', exclude={'site-packages','__pycache__'})
            self.tree(Path(sysconfig.get_path('purelib')), self.root/'site', exclude={'__pycache__'})
            library = Path(sys.base_prefix)/'lib'/sysconfig.get_config_var('LDLIBRARY')
            for name in {library.name, library.resolve().name}:
                self.copy(library.resolve(), self.root/'python/lib'/name)
            self.copy(Path(signer), self.root/'signer', executable=True)
            for path in reversed(tuple(self.records)):
                if path.is_dir(): os.chmod(path, 0o555)
            self.verify()
        except BaseException:
            self.close()
            raise

    def directory(self, path):
        if path in self.records: return
        self.directory(path.parent)
        path.mkdir(mode=0o700); self.records[path] = identity(path)

    def copy(self, source, target, *, executable=False):
        info = source.lstat()
        require(stat.S_ISREG(info.st_mode) and not source.is_symlink() and info.st_nlink == 1
            and info.st_size <= 64*1024*1024, 'SOURCE')
        raw = source.read_bytes()
        require(source.lstat() == info, 'SOURCE')
        self.directory(target.parent)
        fd = os.open(target, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        os.chmod(target, 0o555 if executable else 0o444)
        self.records[target] = identity(target)
        self.digests[target] = (hashlib.sha256(raw).digest(), 0o555 if executable else 0o444)

    def tree(self, source, target, *, exclude):
        require(not source.is_symlink() and source.is_dir(), 'SOURCE')
        self.directory(target)
        for path in sorted(source.iterdir()):
            if path.name in exclude: continue
            require(not path.is_symlink(), 'SOURCE')
            if path.is_dir(): self.tree(path, target/path.name, exclude=exclude)
            else: self.copy(path, target/path.name)

    def ownership(self):
        authorize()
        require(not self.closed and self.root.parent == Path('/opt'), 'OWNERSHIP')
        children = {}
        for path in self.records:
            if path != self.root: children.setdefault(path.parent,set()).add(path)
        for path, expected in self.records.items():
            require(identity(path) == expected, 'OWNERSHIP')
            if path.is_dir():
                require(set(path.iterdir()) == children.get(path,set()), 'OWNERSHIP')

    def verify(self):
        self.ownership()
        for path in self.records:
            require(stat.S_IMODE(path.stat().st_mode) == (self.digests[path][1] if path in self.digests else 0o555), 'OWNERSHIP')
        for path, (digest, _mode) in self.digests.items():
            require(hashlib.sha256(path.read_bytes()).digest() == digest, 'SOURCE')

    def close(self):
        if self.closed: return
        self.ownership()
        for path in self.records:
            if path.is_dir(): os.chmod(path, 0o700)
        for path in reversed(tuple(self.records)):
            if path.is_dir(): path.rmdir()
            else: path.unlink()
        self.closed = True


class Applications:
    """No adoption, numeric-PID signalling, Docker access or shared credentials."""
    def __init__(self, plan, transport, closure, journal):
        authorize(); validate_plan(plan); closure.verify()
        import pwd, grp
        self.plan, self.containers, self.closure = plan, transport, closure
        self.accounts = {}
        for service in set(SLOTS.values()):
            account = pwd.getpwnam('evote_'+service)
            require(account.pw_uid > 0 and account.pw_gid > 0 and account.pw_dir == '/nonexistent'
                and account.pw_shell == '/usr/sbin/nologin'
                and grp.getgrgid(account.pw_gid).gr_name not in {'docker','sudo','adm'}
                and not any(account.pw_name in group.gr_mem for group in grp.getgrall()), 'OWNERSHIP')
            self.accounts[service] = account.pw_uid, account.pw_gid
        require(len({v[0] for v in self.accounts.values()}) == len(self.accounts)
            and len({v[1] for v in self.accounts.values()}) == len(self.accounts), 'OWNERSHIP')
        self.children = {}; self.responses = {}; self.ready_slots = set()
        self.closed = False; self.close_failure = None
        require(Path(journal).is_absolute() and not Path(journal).is_symlink()
            and Path(journal).parent.stat().st_uid == 0
            and stat.S_IMODE(Path(journal).parent.stat().st_mode) == 0o711, 'OWNERSHIP')
        self.registry = os.fdopen(os.open(journal, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600), 'w')

    def record(self, event, ref):
        self.registry.write(json.dumps(dict(event=event, **vars(ref)))+'\n')
        self.registry.flush(); os.fsync(self.registry.fileno())

    def start(self, slot, config):
        authorize(); self.closure.verify()
        require(not self.closed and slot in SLOTS and slot not in self.children, 'LIFECYCLE')
        service = launch_configuration(slot,config)
        require(config['plan'] == self.plan, 'IDENTITY')
        for role in SERVICES[service]['roles']:
            from deployment.local_demo_policy import ROLE_DATABASE
            self.containers.verify(ROLE_DATABASE[role])
        uid, gid = self.accounts[service]
        parent, channel = socket.socketpair()
        listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen(64)
        raw = json.dumps(config, separators=(',',':')).encode()+b'\n'
        require(len(raw) <= 131072, 'CONFIG')
        process = pidfd = None
        try:
            bootstrap = "import sys;sys.path[:0]=[sys.argv[1],sys.argv[2]];from scripts.guarded_election_services import worker;worker()"
            process = subprocess.Popen([str(self.closure.root/'python/bin/python3'), '-I','-S','-B','-c',bootstrap,
                str(self.closure.root/'site'), str(self.closure.root/'source'), slot, str(channel.fileno()), str(listener.fileno())],
                cwd=self.closure.root/'source', env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},
                user=uid, group=gid, extra_groups=[], umask=0o077, pass_fds=(channel.fileno(),listener.fileno()),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
            pidfd = os.pidfd_open(process.pid)
            ref = observe(self.plan['identifiers']['profile'], service, process.pid)
            require(ref.uid == uid and process.poll() is None, 'OWNERSHIP')
            self.children[slot] = process, pidfd, ref
            self.record('started', ref)
            # The unchanged private broker authorizes kinds from SERVICES[service].
            threading.Thread(target=Supervisor._broker, args=(self,parent,service), daemon=True).start()
            ready = Transcript(process.stdout)
            self.responses[slot] = ready
            process.stdin.write(raw); process.stdin.flush()
            require(ready.get(timeout=60) == b'READY\n' and process.poll() is None, 'LIFECYCLE')
            self.ready_slots.add(slot)
            require(observe(ref.profile,service,process.pid) == ref, 'OWNERSHIP')
            self.record('ready', ref)
            return 'http://127.0.0.1:'+str(listener.getsockname()[1])
        except BaseException as primary:
            try:
                if process is None: parent.close()
                elif slot not in self.children:
                    process.stdin.close(); parent.close()
                    if pidfd is not None:
                        signal.pidfd_send_signal(pidfd, signal.SIGTERM); process.wait(timeout=20); os.close(pidfd)
                    else: process.wait(timeout=5)
            except BaseException as cleanup:
                primary.cleanup_failures = (*getattr(primary,'cleanup_failures',()),cleanup)
                primary.preserve_resources = True
            raise
        finally:
            channel.close(); listener.close()

    def close(self):
        authorize()
        if self.closed:
            if self.close_failure is not None: raise self.close_failure
            return
        self.closed = True
        failures = []
        for slot, (process, pidfd, ref) in reversed(tuple(self.children.items())):
            expected = False
            try:
                shutdown(process,pidfd,ref,self.responses[slot],ready=slot in self.ready_slots); expected = True
            except BaseException as error: failures.append(error)
            # Only a reaped, exclusively created child may have its descriptors
            # released. Live/ambiguous children retain their pidfd and resources.
            try:
                if process.poll() is None: continue
                # Never close a buffered stream under a blocked reader: an
                # inherited writer could otherwise hang cleanup indefinitely.
                reader = self.responses[slot].reader
                reader.join(timeout=1)
                require(not reader.is_alive(), 'LIFECYCLE')
            except BaseException as error:
                failures.append(error)
                continue
            before = len(failures)
            for release in (process.stdin.close, process.stdout.close, lambda: os.close(pidfd)):
                try: release()
                except BaseException as error: failures.append(error)
            try:
                self.record('stopped' if expected and len(failures)==before else 'failed',ref)
            except BaseException as error: failures.append(error)
            if len(failures)==before:
                del self.children[slot]; self.responses.pop(slot,None)
        if not self.children:
            try: self.registry.close()
            except BaseException as error: failures.append(error)
        if failures:
            self.close_failure = LifecycleFailure(failures,preserve_resources=bool(self.children))
            raise self.close_failure

    @contextmanager
    def public_child(self, command, *, env=None, cwd=None):
        """Existing Chromium/Vite driver as the hosted runner, never as root.

        Only the two reviewed public entrypoints are accepted. No service package,
        signing key or DB credential goes to this browser/frontend capability.
        These remain trusted CI programs, not proof of VM OS sandboxing.
        """
        authorize()
        import pwd
        runner = pwd.getpwnam('runner')
        require(runner.pw_uid > 0 and Path(cwd) == ROOT/'frontend', 'OWNERSHIP')
        scripts = {str(ROOT/'frontend/node_modules/vite/bin/vite.js'),str(ROOT/'frontend/tests/real-voting-tally.mjs')}
        require(len(scripts.intersection(command)) == 1 and Path(command[0]).is_absolute(), 'SOURCE')
        environment = dict(os.environ if env is None else env, HOME=runner.pw_dir)
        process = subprocess.Popen(command,cwd=cwd,env=environment,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,text=True,user=runner.pw_uid,group=runner.pw_gid,extra_groups=[],umask=0o077)
        pidfd = None; ref = None
        primary = None
        try:
            pidfd = os.pidfd_open(process.pid)
            ref = observe(self.plan['identifiers']['profile'],'web_a',process.pid)
            require(ref.uid == runner.pw_uid and process.poll() is None, 'OWNERSHIP')
            self.record('started',ref)
            yield process
        except BaseException as error:
            primary = error
            raise
        finally:
            # Chromium is expected to exit 0 after its private recovered event;
            # Vite must remain alive until this context requests SIGTERM.
            failures = []
            frontend = str(ROOT/'frontend/node_modules/vite/bin/vite.js') in command
            premature = process.poll() is not None and (frontend or process.returncode != 0)
            if premature: failures.append(ReviewRefused('LIFECYCLE'))
            try:
                if pidfd is None:
                    process.stdin.close(); process.wait(timeout=5)
                elif ref is not None:
                    if process.poll() is None:
                        require(observe(ref.profile,ref.service,process.pid) == ref, 'OWNERSHIP')
                        require(process.poll() is None, 'LIFECYCLE')
                        signal.pidfd_send_signal(pidfd,signal.SIGTERM)
                        require(process.wait(timeout=25) in (0,-signal.SIGTERM), 'LIFECYCLE')
                    self.record('failed' if premature else 'stopped',ref)
                else:
                    # No private configuration was sent before ownership was
                    # recorded. The exclusive pidfd cannot target a reused PID.
                    process.stdin.close()
                    signal.pidfd_send_signal(pidfd,signal.SIGTERM); process.wait(timeout=25)
            except BaseException as error: failures.append(error)
            preserve = process.poll() is None
            if not preserve:
                for action in (process.stdin.close,process.stdout.close):
                    try: action()
                    except BaseException as error: failures.append(error)
                if pidfd is not None:
                    try: os.close(pidfd)
                    except BaseException as error: failures.append(error); preserve = True
            if failures:
                failure = LifecycleFailure(failures,preserve_resources=preserve)
                if primary is not None:
                    primary.cleanup_failures = (*getattr(primary,'cleanup_failures',()),failure)
                    primary.preserve_resources = preserve or getattr(primary,'preserve_resources',False)
                else: raise failure


class InterruptedPublisher:
    """Private hosted Admin slot: roll back exactly the first OPEN and CLOSE RPCs."""
    def __init__(self, connect, election, digest, actor):
        from backend.admin.store import RAPublisherStore
        self.real = RAPublisherStore(connect)
        self.target = election, digest, actor
        self.failed = False
        self.step = 0
        self.prepared = False

    def prepare(self, election, raw, signature, spki, reference, actor):
        require((election, hashlib.sha256(raw).digest(), actor) == self.target
                and not self.failed and not self.prepared and self.step < 4, 'IDENTITY')
        reply = self.real.prepare(election, raw, signature, spki, reference, actor)
        require(reply == {'config_hash': self.target[1].hex()}, 'IDENTITY')
        self.prepared = True
        return reply

    def reconcile(self, election, digest, closed, actor):
        from backend.admin.store import RAPublisherStore, AdminError
        from psycopg import Transaction, pq
        require(not self.failed and self.prepared and self.step < 4 and closed is (self.step >= 2)
                and (election, digest, actor) == self.target, 'LIFECYCLE')
        self.prepared = False
        # Sticky until the entire RPC, transaction and connection scope succeed.
        # Store translates driver failures to 503, just like the intended fault.
        self.failed = True
        inject = self.step % 2 == 0
        if inject:
            verified = False

            def idle(conn):
                require(conn.closed is False and conn.broken is False
                        and conn.info.status is pq.ConnStatus.OK
                        and conn.info.transaction_status is pq.TransactionStatus.IDLE, 'LIFECYCLE')

            @contextmanager
            def interrupted():
                nonlocal verified
                with self.real.connect() as conn:
                    idle(conn)
                    with conn.transaction(force_rollback=True) as tx:
                        require(tx.connection is conn and tx.savepoint_name in (None, '')
                                and tx.status is Transaction.Status.ACTIVE, 'LIFECYCLE')
                        yield conn
                    # psycopg can return from __exit__ with FAILED, or mark an
                    # explicit rollback before the server has processed it.
                    require(tx.connection is conn and
                            tx.status is Transaction.Status.ROLLED_BACK_EXPLICITLY, 'LIFECYCLE')
                    idle(conn)
                    verified = True
            result = RAPublisherStore(interrupted).reconcile(election,digest,closed,actor)
            require(verified, 'LIFECYCLE')
        else:
            result = self.real.reconcile(election,digest,closed,actor)
        require(result == dict(config_hash=digest.hex(),enabled=not closed,closed=closed), 'IDENTITY')
        self.step += 1
        self.failed = False
        if inject: raise AdminError(503)
        return result

    def verify_complete(self):
        require(not self.failed and self.step == 4 and not self.prepared, 'LIFECYCLE')


def worker():
    """Private exec entrypoint; receives one package, listener and boundary FD."""
    stopping = threading.Event()
    try:
        from backend.crypto.credential_protocol import strict_json
        from deployment.local_runtime_apps import create_app
        from deployment.local_runtime_worker import owns_listener
        import uvicorn
        safe_environment()
        require(sys.platform == 'linux' and os.geteuid() > 0 and len(sys.argv) == 6, 'ENVIRONMENT')
        require(not os.access('/var/run/docker.sock', os.R_OK|os.W_OK), 'OWNERSHIP')
        slot, boundary_fd, listener_fd = sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
        require(slot in SLOTS and boundary_fd > 2 and listener_fd > 2 and boundary_fd != listener_fd, 'CONFIG')
        service = SLOTS[slot]
        client, listener = BoundaryClient(boundary_fd), socket.socket(fileno=listener_fd)
        require(client.channel.family == socket.AF_UNIX and client.channel.type == socket.SOCK_STREAM, 'OWNERSHIP')
        import struct
        peer_pid, peer_uid, _peer_gid = struct.unpack('3i',client.channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        require(peer_uid == 0 and peer_pid == os.getppid(), 'OWNERSHIP')
        require(listener.family == socket.AF_INET and listener.getsockname()[0] == '127.0.0.1'
            and listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN) == 1, 'OWNERSHIP')
        raw = sys.stdin.buffer.readline(131073)
        require(0 < len(raw) <= 131072 and raw.endswith(b'\n'), 'CONFIG')
        config = strict_json(raw); del raw
        require(launch_configuration(slot,config) == service, 'CONFIG')
        outsider = config.pop('test_principal') if slot == 'admin_outsider' else None
        transition = config.pop('election_bundle') if slot == 'admin_transitions' else None
        validate_configuration(config, service)
        def request_stop():
            if sys.stdin.buffer.readline(6) == b'STOP\n':
                stopping.set(); print('STOPPING',flush=True)
        threading.Thread(target=request_stop,daemon=True).start()
        def terminate(_signum,_frame):
            raise SystemExit(0 if stopping.is_set() else 2)
        signal.signal(signal.SIGTERM, terminate)
        with ExitStack() as resources:
            resources.callback(client.channel.close); resources.callback(listener.close)
            from deployment.local_demo_policy import ROLE_DATABASE
            extra = {name:config[name] for name in ('election_bundle','signer_digest','evidence_directory') if name in config}
            if 'signer' in config: extra['signer_binary'] = config['signer']
            boundaries = {role:client.for_kind(ROLE_DATABASE[role]) for role in SERVICES[service]['roles']}
            if slot not in {'admin_outsider','admin_transitions'}:
                app = create_app(config['plan'],service,config['package'],boundaries,resources,**extra)
            else:
                # Private hosted negative-test slots use real Admin auth and stores.
                from uuid import UUID
                from backend.admin.auth import AdminAuthentication
                from backend.admin.router import create_admin_app
                from backend.admin.service import AdminService, ManifestAuthority
                from backend.admin.store import VotingAdminStore, RAPublisherStore
                from deployment.local_runtime_apps import private_key, public_keyset
                from deployment.local_runtime_database import connection_factory
                from backend.crypto.credential_protocol import b64decode
                from pydantic import SecretStr
                principal = config['plan']['identifiers']['admin'] if transition is not None else outsider
                package = config['package']
                factories = {role:connection_factory(config['plan'],service,role,SecretStr(password),boundary=boundaries[role])
                    for role,password in package['passwords'].items()}
                for factory in factories.values():
                    with factory(): pass
                store = VotingAdminStore(factories['voting_admin_login']); entry = package['verifiers']['admin']
                auth = AdminAuthentication(store,principal,entry['username'],b64decode(entry['salt'],16),b64decode(entry['digest'],32))
                connect = factories['ra_election_publisher_login']
                publisher = RAPublisherStore(connect)
                if slot == 'admin_transitions':
                    from backend.crypto.credential_protocol import verify_manifest
                    election = transition['manifest']['election_id']
                    _,digest = verify_manifest(transition,b64decode(package['public']['manifest_signing']['pin'],32),election)
                    publisher = InterruptedPublisher(connect,UUID(election),bytes.fromhex(digest),UUID(principal))
                    resources.callback(publisher.verify_complete)
                app = create_admin_app(AdminService(auth,store,publisher,
                    ManifestAuthority(private_key(package,'manifest_signing'),b64decode(package['public']['manifest_signing']['pin'],32)),
                    public_keyset(config['plan'],package['public'])))
            port = listener.getsockname()[1]; del config
            require(owns_listener(os.getpid(),port), 'OWNERSHIP')
            server = ReadyServer(uvicorn.Config(app,host='127.0.0.1',port=port,proxy_headers=False,
                forwarded_allow_ips='',access_log=False,log_level='critical',server_header=False))
            server.run(sockets=[listener])
            require(False,'LIFECYCLE')  # Returning on its own is never shutdown.
    except SystemExit as error:
        if error.code == 0 and stopping.is_set():
            print('STOPPED',flush=True); return
        raise
    except BaseException:
        # Never expose exception strings, SQL parameters, keys or private config.
        raise SystemExit(2) from None
