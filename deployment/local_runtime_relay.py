"""Owned, credential-free loopback transport. Imports never start a relay.

Only the controller collects Docker evidence. Each unprivileged worker gets a
prebound IPv4 loopback socket, a public frozen endpoint and a private lease pipe.
There is no target CLI, SQL interpretation, payload logging or process adoption.
"""
from dataclasses import dataclass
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
import threading
import time

from deployment.local_demo_policy import ROOT, ReviewRefused, WORKER_BOOT_PREDICATES, WORKER_BOOT_CATEGORIES, canonical, database_spec, require
from deployment.local_runtime_boundary import container_check, verify_vm
from deployment.local_runtime_processes import observe, verify_binary, verify_repository


def listener_owned(pid, port, inode):
    links = set()
    for path in Path('/proc',str(pid),'fd').iterdir():
        try: links.add(os.readlink(path))
        except FileNotFoundError: pass
    if 'socket:['+str(inode)+']' not in links: return False
    for line in Path('/proc/net/tcp').read_text().splitlines()[1:]:
        fields = line.split()
        if fields[3] == '0A' and fields[1] == '0100007F:'+format(port,'04X') and fields[9] == str(inode): return True
    return False


def worker_failure(reply):
    """Recognize only a bounded refusal; READY never excuses a prior failure."""
    if type(reply) is not bytes or len(reply) > 65: return None
    try:
        fields = reply.decode('ascii').split(' ')
    except UnicodeError: return None
    if len(fields) == 4 and fields[:2] == ['REFUSED','relay']:
        predicate,category = fields[2],fields[3].removesuffix('\n')
        if predicate in WORKER_BOOT_PREDICATES and category in WORKER_BOOT_CATEGORIES and reply == ('REFUSED relay '+predicate+' '+category+'\n').encode('ascii'):
            error = ReviewRefused('LIFECYCLE'); error.container_predicate = predicate
            error.worker_category = category
            return error
    return None


def accept_ready(reply):
    """Decode only bounded fixed control frames; never reflect child output."""
    with container_check('relay_ready_frame'):
        require(type(reply) is bytes and len(reply) <= 65, 'LIFECYCLE')
        if reply == b'READY\n': return
        if reply == b'':
            with container_check('relay_ready_eof'): require(False, 'LIFECYCLE')
        failure = worker_failure(reply)
        if failure is not None: raise failure
        require(False, 'LIFECYCLE')


def send_config(process, config, response):
    with container_check('relay_config_pipe'):
        try:
            process.stdin.write(canonical(config)+b'\n'); process.stdin.flush(); process.stdin.close()
        except OSError:
            try: process.stdin.close()
            except OSError: pass
            # Early worker guards can refuse before reading stdin. Preserve
            # their fixed refusal instead of losing it to a BrokenPipe race.
            try: reply = response.get(timeout=1)
            except queue.Empty: reply = None
            failure = worker_failure(reply)
            if failure is not None: raise failure
            raise  # A READY/unknown/missing frame cannot turn a write error into success.


@dataclass
class Child:
    process: object
    pidfd: int
    ref: object
    endpoint: object
    inode: int
    channel: object
    thread: object = None
    ready: bool = False
    invalid: bool = False


class RelaySupervisor:
    @classmethod
    def local(cls, source, accounts, journal, python, python_digest):
        verify_vm(source.plan,source.approval); verify_repository()
        binary = verify_binary(python,python_digest)
        return cls(source,accounts,journal,binary,hosted=False)

    @classmethod
    def hosted(cls, source, accounts, journal):
        from scripts.voting_postgres_ci import require_ci
        with container_check('relay_hosted_guard'): require_ci()
        # The runner's toolcache/venv can be runner-writable. The stdlib-only
        # child uses Ubuntu's fixed root-owned system Python (3.12 on 24.04);
        # backend/tests retain the locked 3.11.9 environment.
        with container_check('relay_worker_binary'):
            binary = Path('/usr/bin/python3').resolve(strict=True)
            verify_binary(binary,hashlib.sha256(binary.read_bytes()).hexdigest())
        manager = cls(source,accounts,journal,binary,hosted=True)
        try:
            from deployment.hosted_relay_source import HostedRelaySource
            manager.code = HostedRelaySource.create(source.plan)
            manager.worker_root = manager.code.root
            return manager
        except BaseException:
            manager.close(); raise

    def __init__(self, source, accounts, journal, python, *, hosted):
        import grp
        import pwd
        with container_check('relay_controller'):
            require(sys.platform == 'linux' and os.geteuid() == 0 and set(accounts) == {'ra','voting'}, 'OWNERSHIP')
        with container_check('relay_accounts'):
            require(len({uid for uid,gid in accounts.values()}) == 2 and len({gid for uid,gid in accounts.values()}) == 2, 'OWNERSHIP')
        for kind,(uid,gid) in accounts.items():
            with container_check('relay_accounts'):
                entry = pwd.getpwuid(uid)
                require(uid > 0 and gid > 0 and entry.pw_name == 'evote_relay_'+kind and entry.pw_gid == gid
                    and entry.pw_shell in {'/usr/sbin/nologin','/bin/false'} and entry.pw_dir in {'/nonexistent','/var/empty'}, 'OWNERSHIP')
            with container_check('relay_account_groups'):
                require(not any(g.gr_name in {'docker','sudo','adm'} and (g.gr_gid == gid or entry.pw_name in g.gr_mem) for g in grp.getgrall()), 'OWNERSHIP')
        # CI checkout is runner-owned, but no relay account may modify it.
        for path in (ROOT,*ROOT.parents,*(ROOT/name for name in ('deployment/local_runtime_relay.py',
                'deployment/local_runtime_relay_worker.py','deployment/local_runtime_boundary.py','deployment/local_demo_policy.py',
                'deployment/local_runtime_processes.py','deployment/local_demo_lifecycle.py'))):
            with container_check('relay_source_metadata'): info = path.stat()
            with container_check('relay_source_owner'):
                require(info.st_uid not in {v[0] for v in accounts.values()}, 'SOURCE')
            with container_check('relay_source_world_write'):
                require(not info.st_mode & 0o002, 'SOURCE')
            with container_check('relay_source_group_write'):
                require(not (info.st_gid in {v[1] for v in accounts.values()} and info.st_mode & 0o020), 'SOURCE')
        path = Path(journal)
        with container_check('relay_journal'):
            require(path.is_absolute() and not path.is_symlink() and path.parent.stat().st_uid == 0
                and stat.S_IMODE(path.parent.stat().st_mode) == 0o700, 'OWNERSHIP')
            self.journal = os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'w')
        self.source,self.accounts,self.python,self.hosted = source,dict(accounts),Path(python),hosted
        self.plan,self.approval,self.ids = source.plan,source.approval,source.ids
        self.children,self.closed = {},False
        self.lock = threading.RLock(); self.journal_lock = threading.Lock()
        with container_check('relay_boot_identity'):
            self.boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.code,self.worker_root = None,ROOT

    def _collect(self, kind):
        if self.code is not None: self.code.verify()
        if self.hosted:
            from scripts.voting_postgres_ci import require_ci
            require_ci()
        else: verify_vm(self.plan,self.approval)
        return self.source.endpoint(kind)

    def _record(self, event, child):
        with self.journal_lock:
            if self.journal.closed: return
            self.journal.write(json.dumps(dict(event=event,**vars(child.ref),listener_inode=child.inode,
                endpoint_digest=hashlib.sha256(canonical(vars(child.endpoint))).hexdigest()),sort_keys=True)+'\n')
            self.journal.flush(); os.fsync(self.journal.fileno())

    def _invalidate(self, child):
        with self.lock:
            if child.invalid: return
            child.invalid = True
            try: child.channel.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            child.channel.close()
            self._record('invalidated',child)

    def _same_endpoint(self, kind, child):
        with container_check('relay_endpoint_changed'):
            require(self._collect(kind) == child.endpoint, 'IDENTITY')

    def _broker(self, kind, child):
        try:
            with child.channel.makefile('rwb',buffering=0) as stream:
                while not child.invalid:
                    request = stream.readline(17)
                    if not request: break
                    require(request == b'CHECK\n', 'OWNERSHIP')
                    self._same_endpoint(kind,child)
                    stream.write(b'OK\n')
        except Exception: pass  # No raw exception or target/payload logging.
        finally: self._invalidate(child)

    def _identity(self, kind, child, *, ready=True):
        with container_check('relay_identity'):
            require(not child.invalid and (child.ready or not ready) and child.process.poll() is None
                and observe(self.plan['identifiers']['profile'],'relay_'+kind,child.process.pid) == child.ref
                and child.ref.boot_id == self.boot, 'OWNERSHIP')
        with container_check('relay_listener'):
            require(listener_owned(child.process.pid,database_spec(self.plan,kind)['port'],child.inode), 'OWNERSHIP')

    def verify(self, kind):
        with container_check('relay_identity'):
            require(not self.closed and kind in self.children, 'LIFECYCLE')
        child = self.children[kind]
        try:
            self._same_endpoint(kind,child); self._identity(kind,child)
        except Exception:
            self._invalidate(child); raise

    def _reachable(self, endpoint):
        with container_check('relay_reachability'):
            deadline = time.monotonic()+40
            while True:
                require(self._collect(endpoint.kind) == endpoint, 'IDENTITY')
                try:
                    with socket.create_connection((endpoint.address,5432),timeout=1) as probe:
                        require(probe.getpeername() == (endpoint.address,5432), 'IDENTITY')
                    return
                except OSError:
                    require(time.monotonic() < deadline, 'LIFECYCLE')
                    time.sleep(0.2)

    def start_one(self, kind):
        with container_check('relay_startup'):
            require(not self.closed and kind in {'ra','voting'} and kind not in self.children, 'LIFECYCLE')
            endpoint = self._collect(kind).validate()
            require(endpoint.kind == kind, 'IDENTITY'); self._reachable(endpoint)
            with container_check('relay_listener'):
                listener = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            parent = control = process = pidfd = None
            try:
                with container_check('relay_listener'):
                    listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                    listener.bind(('127.0.0.1',database_spec(self.plan,kind)['port'])); listener.listen(32)
                    inode = os.fstat(listener.fileno()).st_ino
                with container_check('relay_spawn'):
                    parent,control = socket.socketpair()
                    uid,gid = self.accounts[kind]
                    process = subprocess.Popen([str(self.python),'-I','-S','-B',str(self.worker_root/'deployment/local_runtime_relay_worker.py'),
                        str(listener.fileno()),str(control.fileno())],cwd=self.worker_root,
                        env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','PYTHONUNBUFFERED':'1'},
                        user=uid,group=gid,extra_groups=[],umask=0o077,start_new_session=True,
                        pass_fds=(listener.fileno(),control.fileno()),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
                with container_check('relay_pidfd'): pidfd = os.pidfd_open(process.pid)
                with container_check('relay_process_observation'):
                    ref = observe(self.plan['identifiers']['profile'],'relay_'+kind,process.pid)
                    require(ref.uid == uid and ref.boot_id == self.boot and process.poll() is None, 'OWNERSHIP')
                child = Child(process,pidfd,ref,endpoint,inode,parent)
                self.children[kind] = child
                with container_check('relay_journal'): self._record('started',child)
                with container_check('relay_fd_transfer'): control.close(); listener.close()
                with container_check('relay_lease'):
                    child.thread = threading.Thread(target=self._broker,args=(kind,child),daemon=True); child.thread.start()
                config = dict(profile=self.plan['identifiers']['profile'],kind=kind,endpoint=vars(endpoint),
                    parent_pid=os.getpid(),parent_uid=os.geteuid(),boot=self.boot,inode=inode)
                response = queue.Queue(maxsize=1)
                def read_ready():
                    try: response.put(process.stdout.readline(65))
                    except Exception: response.put(b'')
                threading.Thread(target=read_ready,daemon=True).start()
                send_config(process,config,response)
                with container_check('relay_ready_timeout'): reply = response.get(timeout=30)
                accept_ready(reply)
                self._identity(kind,child,ready=False); child.ready = True; self._record('ready',child)
            except BaseException:
                listener.close()
                if control is not None: control.close()
                if kind not in self.children:
                    if parent is not None: parent.close()
                    if process is not None:
                        process.stdin.close()
                        if pidfd is not None:
                            try: signal.pidfd_send_signal(pidfd,signal.SIGTERM)
                            except ProcessLookupError: require(process.poll() is not None, 'OWNERSHIP')
                            process.wait(timeout=20); os.close(pidfd)
                        else: process.wait(timeout=5)
                raise

    def start_all(self):
        try:
            for kind in ('ra','voting'): self.start_one(kind)
        except BaseException:
            self.close(); raise
        return self

    def stop_one(self, kind):
        child = self.children[kind]
        self._invalidate(child)  # EOF makes a healthy worker close active streams.
        with container_check('relay_cleanup'):
            if child.process.poll() is None:
                try:
                    require(observe(self.plan['identifiers']['profile'],'relay_'+kind,child.process.pid) == child.ref
                        and child.ref.boot_id == self.boot, 'OWNERSHIP')
                    signal.pidfd_send_signal(child.pidfd,signal.SIGTERM)
                except (FileNotFoundError,ProcessLookupError):
                    # EOF can finish this exact child between poll, /proc and
                    # pidfd signalling. Accept only a confirmed Popen exit;
                    # never infer permission to signal a different process.
                    require(child.process.poll() is not None, 'OWNERSHIP')
            child.process.wait(timeout=20)
            if child.thread is not None: child.thread.join(timeout=2)
            self._record('stopped',child); os.close(child.pidfd)
            child.process.stdout.close(); del self.children[kind]

    def restart(self, kind):
        require(not self.closed, 'LIFECYCLE')
        if kind in self.children: self.stop_one(kind)
        self.start_one(kind)  # New live endpoint, reachability, socket and pidfd.

    def close(self):
        with container_check('relay_cleanup'):
            self.closed = True; refused = []
            for kind in reversed(tuple(self.children)):
                try: self.stop_one(kind)
                except Exception: refused.append(kind)
            require(not refused, 'OWNERSHIP')
            if getattr(self,'code',None) is not None: self.code.close()
            with self.journal_lock: self.journal.close()
