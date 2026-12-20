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
import secrets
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



FIXTURE_ROLES=('relay_ra','relay_voting','admin','voting','tally','publisher','board','ra_a','ra_b','web_admin','web_a','web_b')
FIXTURE_POOL=range(30000,30256)  # Bounded selection pool, never proof of isolation.
FIXTURE_RESERVED=set(range(61000,62200))|{0,101,999,65534}
FIXTURE_IMAGE='postgres:18-bookworm@sha256:ece55f7868da684e400f82f1030a050718adbdd65c23aa500c486f6e2950dc0f'


def fixture_unknown():raise ReviewRefused('IDENTITY')


def fixture_map(raw,identity):
    if type(raw) is not str:fixture_unknown()
    try:
        rows=[tuple(int(n) for n in row.split()) for row in raw.splitlines()]
        if not rows or len(rows)>32 or any(len(r)!=3 or min(r)<0 or r[2]==0 for r in rows):fixture_unknown()
        hits=[outside+identity-inside for inside,outside,count in rows if inside<=identity<inside+count]
        if len(hits)!=1:fixture_unknown()
        return hits[0]
    except (ValueError,TypeError):fixture_unknown()


def fixture_process(pid,proc=Path('/proc')):
    def read(name):
        with (proc/str(pid)/name).open('rb') as stream:
            raw=stream.read(16385)
        if len(raw)>16384:fixture_unknown()
        return raw.decode('ascii')
    def ticks():return int(read('stat').rsplit(')',1)[1].split()[19])
    before=ticks();status=read('status')
    def values(text,label):return {int(n) for n in next(v for v in text.splitlines() if v.startswith(label+':')).split()[1:]}
    uids=values(status,'Uid')
    primary_gids,supplementary_gids=values(status,'Gid'),values(status,'Groups')
    gids=primary_gids|supplementary_gids
    try:
        maps=(read('uid_map'),read('gid_map'))
        ns=tuple((proc/str(pid)/'ns'/name).stat().st_ino for name in ('pid','user'))
        if (read('uid_map'),read('gid_map'))!=maps:fixture_unknown()
        again=tuple((proc/str(pid)/'ns'/name).stat().st_ino for name in ('pid','user'))
        if again!=ns:fixture_unknown()
    except OSError:maps=None;ns=None
    after=read('status');zombie=next(v for v in after.splitlines() if v.startswith('State:')).split()[1]=='Z'
    if ticks()!=before or values(after,'Uid')!=uids or values(after,'Gid')!=primary_gids or values(after,'Groups')!=supplementary_gids:fixture_unknown()
    if maps is None and not zombie:fixture_unknown()
    return dict(start=before,uids=uids,gids=gids,primary_gids=primary_gids,supplementary_gids=supplementary_gids,maps=maps,ns=ns,zombie=zombie)



def fixture_host_snapshot():
    import pwd,grp
    uids={p.pw_uid for p in pwd.getpwall()}|FIXTURE_RESERVED
    gids={g.gr_gid for g in grp.getgrall()}|FIXTURE_RESERVED
    ranges=[]
    for filename in ('/etc/subuid','/etc/subgid'):
        path=Path(filename)
        if path.exists():
            raw=path.read_text();require(len(raw)<=1000000,'IDENTITY')
            for row in raw.splitlines():
                if not row.strip():continue
                parts=row.split(':');require(len(parts)==3,'IDENTITY')
                start,count=int(parts[1]),int(parts[2]);require(start>=0 and count>0,'IDENTITY');ranges.append((start,start+count))
    count=0
    with os.scandir('/proc') as entries:
        for entry in entries:
            if not entry.name.isdigit():continue
            count+=1;require(count<=4096,'IDENTITY')
            try:sample=fixture_process(int(entry.name))
            except FileNotFoundError:continue
            uids.update(sample['uids']);gids.update(sample['gids'])
            for raw_map in sample['maps'] or ():
                rows=[tuple(int(n) for n in line.split()) for line in raw_map.splitlines()]
                require(rows and len(rows)<=32 and all(len(row)==3 and min(row)>=0 and row[2]>0 for row in rows),'IDENTITY')
                ranges.extend((outside,outside+count) for inside,outside,count in rows if inside!=outside)
    return uids,gids,ranges


def fixture_select(uids,gids,ranges,pool=FIXTURE_POOL):
    selected=[]
    for position,value in enumerate(pool):
        if position>=256:break
        require(type(value) is int and value>0,'IDENTITY')
        if value in uids or value in gids or value in FIXTURE_RESERVED or any(a<=value<b for a,b in ranges):continue
        selected.append(value)
        if len(selected)==len(FIXTURE_ROLES):return dict(zip(FIXTURE_ROLES,selected))
    fixture_unknown()


def fixture_accounts():
    import pwd,grp
    result={}
    for role in FIXTURE_ROLES:
        entry=pwd.getpwnam('evote_'+role);group=grp.getgrgid(entry.pw_gid)
        require(entry.pw_uid>0 and entry.pw_gid>0 and group.gr_name=='evote_'+role
            and entry.pw_dir=='/nonexistent' and entry.pw_shell=='/usr/sbin/nologin'
            and not any(entry.pw_name in g.gr_mem for g in grp.getgrall()),'OWNERSHIP')
        result[role]=(entry.pw_uid,entry.pw_gid)
    require(len({v[0] for v in result.values()})==12 and len({v[1] for v in result.values()})==12,'OWNERSHIP')
    return result


def _provision_fixture_accounts():
    """Hosted disposable fixture only. Partial creations are retained, never adopted."""
    import pwd,grp,fcntl
    authorize()
    path=Path('/run/evote-hosted-identity.lock')
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        value=os.fstat(fd);require(value.st_uid==0 and value.st_nlink==1 and stat.S_ISREG(value.st_mode) and stat.S_IMODE(value.st_mode)==0o600,'OWNERSHIP')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(not {'evote_'+r for r in FIXTURE_ROLES}&{p.pw_name for p in pwd.getpwall()}
            and not {'evote_'+r for r in FIXTURE_ROLES}&{g.gr_name for g in grp.getgrall()},'OWNERSHIP')
        snapshot=fixture_host_snapshot();selected=fixture_select(*snapshot)
        for role,value in selected.items():
            # Reobserve before each creation. NSS tools enforce numeric/name
            # uniqueness atomically; races/failures are refused, never retried.
            used_uid,used_gid,ranges=fixture_host_snapshot()
            require(value not in used_uid and value not in used_gid and not any(a<=value<b for a,b in ranges),'IDENTITY')
            name='evote_'+role
            for command in (['/usr/sbin/groupadd','--system','--gid',str(value),name],
                ['/usr/sbin/useradd','--system','--no-user-group','--uid',str(value),'--gid',str(value),'--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin',name]):
                result=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,check=False)
                require(result.returncode==0,'OWNERSHIP')
            entry=pwd.getpwnam(name);require((entry.pw_uid,entry.pw_gid)==(value,value),'OWNERSHIP')
        accounts=fixture_accounts()
        require(accounts=={role:(value,value) for role,value in selected.items()},'OWNERSHIP')
        # All roles exist before any fixture worker: numeric live identities
        # not represented in NSS must still be absent after provisioning.
        process_count=0
        with os.scandir('/proc') as entries:
            for entry in entries:
                if not entry.name.isdigit():continue
                process_count+=1;require(process_count<=4096,'IDENTITY')
                try:sample=fixture_process(int(entry.name))
                except FileNotFoundError:continue
                require(not sample['uids']&{v[0] for v in accounts.values()} and not sample['gids']&{v[1] for v in accounts.values()},'IDENTITY')
        print('PASS guarded_identity checkpoint=provisioned',flush=True)
    finally:os.close(fd)


def provision_fixture_accounts():
    try:_provision_fixture_accounts();return 0
    except BaseException:
        print('FAIL guarded_identity category=provisioning',flush=True);return 1


def fixture_identity_preflight(plan,transport):
    """Fresh actual-container proof on every default AND retained invocation.

    Provisional allocation is not isolation approval. Known future pinned
    process users 0 and 999 are translated through EACH live namespace map.
    """
    authorize();category='unknown'
    try:
        require(plan['postgres_image']==FIXTURE_IMAGE,'IDENTITY')
        accounts=fixture_accounts();uids={v[0] for v in accounts.values()};gids={v[1] for v in accounts.values()}
        endpoints={};samples={}
        for kind in ('ra','voting'):
            transport.verify(kind);endpoint=transport._collect(kind);sample=fixture_process(endpoint.container_pid)
            future_uid={fixture_map(sample['maps'][0],n) for n in (0,999)}
            future_gid={fixture_map(sample['maps'][1],n) for n in (0,101,999)}
            require(not sample.get('zombie',False) and sample['uids']=={fixture_map(sample['maps'][0],999)} and sample.get('primary_gids')=={fixture_map(sample['maps'][1],999)},'IDENTITY')
            primary=sample.get('primary_gids');supplementary=sample.get('supplementary_gids')
            require(type(primary) is set and type(supplementary) is set
                and all(type(n) is int and n>=0 for n in primary|supplementary)
                and sample['gids']==primary|supplementary,'IDENTITY')
            if uids&future_uid or gids&(future_gid|sample['gids']):category='conflict';fixture_unknown()
            endpoints[kind]=endpoint;samples[kind]=sample
        relays={}
        for kind,child in transport.children.items():
            require(kind in {'ra','voting'} and child.process.poll() is None and observe(plan['identifiers']['profile'],'relay_'+kind,child.process.pid)==child.ref,'OWNERSHIP')
            relays[child.process.pid]=child.ref
        count=0
        with os.scandir('/proc') as entries:
            for entry in entries:
                if not entry.name.isdigit():continue
                count+=1;require(count<=4096,'IDENTITY')
                pid=int(entry.name)
                try:sample=fixture_process(pid)
                except FileNotFoundError:continue
                if not sample['uids']&uids and not sample['gids']&gids:continue
                require(not sample.get('zombie',False),'IDENTITY')
                ref=relays.get(pid)
                expected=accounts.get(ref.service) if ref is not None else None
                if ref is None or expected is None or sample['start']!=ref.start_ticks or sample['uids']!={expected[0]} or sample['gids']!={expected[1]}:
                    category='conflict';fixture_unknown()
        for kind in ('ra','voting'):
            require(transport._collect(kind)==endpoints[kind] and fixture_process(endpoints[kind].container_pid)==samples[kind],'IDENTITY')
        print('PASS guarded_identity checkpoint=verified',flush=True)
    except BaseException:
        print('FAIL guarded_identity category='+category,flush=True);raise


class LifecycleFailure(ReviewRefused):
    """Retain original failures privately; diagnostics must never stringify them."""
    def __init__(self, failures, *, preserve_resources=False):
        super().__init__('LIFECYCLE')
        self.failures = tuple(failures)
        self.preserve_resources = preserve_resources


TEARDOWN_OPERATIONS = frozenset({'shutdown','reader_completion','descriptor_release','journal',
    'frontend_exit','browser_exit','public_release','applications','private_directory','execution_closure',
    'live_identity','stop_request','stopping_frame','pidfd_signal','process_exit','stopped_frame','eof'})
TEARDOWN_SLOTS = frozenset(SLOTS) | {'frontend','browser','controller'}


def teardown_failure(error, slot, operation):
    require(slot in TEARDOWN_SLOTS and operation in TEARDOWN_OPERATIONS, 'CONFIG')
    error.teardown_slot = slot
    if getattr(error,'teardown_operation',None) not in TEARDOWN_OPERATIONS:
        error.teardown_operation = operation
    return error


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
    try:
        phase = 'live_identity'
        require(process.poll() is None, 'LIFECYCLE')
        require(observe(ref.profile,ref.service,process.pid) == ref, 'OWNERSHIP')
        require(process.poll() is None, 'LIFECYCLE')
        def stop():
            process.stdin.write(b'STOP\n'); process.stdin.flush()
        phase = 'stop_request'
        responses.request(1, stop)
        phase = 'stopping_frame'
        frame = responses.get(timeout=25)
        if not ready and frame == b'READY\n': frame = responses.get(timeout=25)
        require(frame == b'STOPPING\n' and process.poll() is None, 'LIFECYCLE')
        require(observe(ref.profile,ref.service,process.pid) == ref, 'OWNERSHIP')
        phase = 'pidfd_signal'
        responses.request(2, lambda: signal.pidfd_send_signal(pidfd,signal.SIGTERM))
        phase = 'process_exit'
        require(process.wait(timeout=25) == 0, 'LIFECYCLE')
        deadline = time.monotonic()+5
        for expected in (b'STOPPED\n', b''):
            phase = 'stopped_frame' if expected else 'eof'
            require(responses.get(timeout=max(0,deadline-time.monotonic())) == expected, 'LIFECYCLE')
    except BaseException as error:
        raise teardown_failure(error,ref.service,phase)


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



_CONTINUATION_KEY = object()

class TransitionContinuation:
    """Root-memory receipt issued only after every owned child stopped cleanly."""
    __slots__ = ('_key','binding','checkpoint','_state','_lock')
    def __init__(self, key, binding, checkpoint):
        require(key is _CONTINUATION_KEY,'LIFECYCLE')
        self._key,self.binding,self.checkpoint=key,binding,checkpoint
        self._state = 'fresh'
        self._lock = threading.Lock()

    def reserve(self, config):
        # Revalidate atomically: inspection alone must never spend a receipt.
        with self._lock:
            transition_start(config,self)
            self._state = 'spent'


def transition_binding(config):
    from deployment.local_demo_policy import canonical
    return hashlib.sha256(canonical([config['plan'],config['election_bundle']])).hexdigest()


def transition_contract(config):
    value=config.get('transition_checkpoint')
    if value is None: return dict(start='INITIAL',stop='COMPLETE',binding=transition_binding(config))
    require(type(value) is dict and set(value)=={'start','stop','binding'},'CONFIG')
    require((value['start'],value['stop']) in {('INITIAL','OPEN'),('OPEN','COMPLETE'),('COMPLETE','COMPLETE')}
            and value['binding']==transition_binding(config),'LIFECYCLE')
    return value


def transition_start(config, receipt=None):
    contract=transition_contract(config)
    if contract['start']!='INITIAL':
        require(type(receipt) is TransitionContinuation and receipt._key is _CONTINUATION_KEY
            and receipt.binding==contract['binding'] and receipt.checkpoint==contract['start']
            and receipt._state=='fresh','LIFECYCLE')
    else: require(receipt is None,'LIFECYCLE')
    return contract


def transition_resume(launches, receipt, phase):
    require(phase in {'OPEN','CLOSED','TALLIED','PUBLISHED'},'CONFIG')
    require(type(receipt) is TransitionContinuation and receipt._key is _CONTINUATION_KEY,'LIFECYCLE')
    config=dict(launches['admin_transitions'])
    previous=transition_contract(config)
    expected='OPEN' if phase=='OPEN' else 'COMPLETE'
    require(receipt.checkpoint==expected==previous['stop'] and receipt.binding==previous['binding'],'LIFECYCLE')
    config['transition_checkpoint']=dict(start=expected,stop='COMPLETE',binding=receipt.binding)
    transition_start(config,receipt)
    return dict(launches,admin_transitions=config)


def launch_configuration(slot, config):
    """Refuse extra capabilities BEFORE sending any bytes to a service UID."""
    require(slot in SLOTS and type(config) is dict, 'CONFIG')
    service = SLOTS[slot]
    extra = ({'signer','signer_digest','election_bundle'} if service in {'ra_a','ra_b'} else
        {'evidence_directory'} if service in {'tally','publisher'} else set())
    if slot == 'admin_transitions':
        extra = {'election_bundle'} | ({'transition_checkpoint'} if 'transition_checkpoint' in config else set())
        transition_contract(config)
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


CLOSURE_CHECKS = frozenset({
    'source_validation','source_inventory','source_copy','source_binding',
    'parent_owner','parent_permissions','unsafe_ancestor','parent_symlink','parent_noexec',
    'parent_identity','parent_acl','parent_cleanup','destination_create','destination_permissions',
    'interpreter','stdlib','dependencies','shared_library','native_signer',
    'ownership','permissions','digest','accounts','service_access','runtime_imports',
    'private_directory','private_journal','closure_verify','closure_cleanup',
})


@contextmanager
def closure_check(code):
    require(code in CLOSURE_CHECKS)
    try:
        yield
    except BaseException as error:
        previous = getattr(error,'closure_check',None)
        if not isinstance(previous,str) or previous not in CLOSURE_CHECKS:
            error.closure_check = code
        raise


def source_identity(info):
    # st_mode includes type and permissions. Windows ctime is creation time;
    # retain it too. Only atime can legitimately change as a result of reading.
    return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,
            info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)


def read_source(source, *, limit=64*1024*1024):
    info = source.lstat()
    require(stat.S_ISREG(info.st_mode) and not source.is_symlink() and info.st_nlink == 1
            and 0 <= info.st_size <= limit, 'SOURCE')
    expected = source_identity(info)
    # Linux is the only execution target. Resolve each directory without
    # following links; the Windows branch supports offline fixture tests only.
    with ExitStack() as stack:
        if os.name == 'posix':
            require(source.is_absolute(), 'SOURCE')
            parent = None
            for part in source.parts[:-1]:
                parent = os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
                stack.callback(os.close,parent)
            fd = os.open(source.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        else:
            fd = os.open(source,os.O_RDONLY|os.O_BINARY)
        stream = stack.enter_context(os.fdopen(fd,'rb'))
        require(source_identity(os.fstat(fd)) == expected, 'SOURCE')
        raw = stream.read(info.st_size+1)
        require(len(raw) == info.st_size and source_identity(os.fstat(fd)) == expected
                and source_identity(source.lstat()) == expected, 'SOURCE')
        return raw


EXECUTION_BASE = Path('/var/lib')


def check_directory(info, *, ancestor):
    with closure_check('parent_symlink'):
        require(not stat.S_ISLNK(info.st_mode), 'OWNERSHIP')
    with closure_check('unsafe_ancestor' if ancestor else 'parent_owner'):
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0, 'OWNERSHIP')
    with closure_check('unsafe_ancestor' if ancestor else 'parent_permissions'):
        require(not info.st_mode & 0o022, 'OWNERSHIP')


def directory_id(info):
    return info.st_dev, info.st_ino


@contextmanager
def trusted_directory(path):
    """Walk from / with pinned descriptors, never resolving a symlink."""
    with closure_check('unsafe_ancestor'):
        require(path.is_absolute() and '..' not in path.parts, 'OWNERSHIP')
    with ExitStack() as stack:
        fd = None
        chain = []
        for part in path.parts:
            ancestor = len(chain)+1 < len(path.parts)
            with closure_check('unsafe_ancestor' if ancestor else 'parent_identity'):
                before = os.stat(part,dir_fd=fd,follow_symlinks=False)
                check_directory(before,ancestor=ancestor)
                fd = os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                stack.callback(os.close,fd)
                after = os.fstat(fd)
                check_directory(after,ancestor=ancestor)
                require(directory_id(before)==directory_id(after), 'OWNERSHIP')
                chain.append(directory_id(after))
        with closure_check('parent_noexec'):
            require(not os.fstatvfs(fd).f_flag & os.ST_NOEXEC, 'SOURCE')
        yield fd, tuple(chain)


def legacy_observation():
    # Evidence only. Never create, execute or change permissions under /opt.
    try:
        with trusted_directory(Path('/opt')): result = 'accepted'
    except (ReviewRefused,OSError) as error:
        result = getattr(error,'closure_check',None)
        if result not in CLOSURE_CHECKS: result = 'unavailable'
    print('INFO guarded_full_election legacy_parent='+result,flush=True)


class ExecutionParent:
    """Exclusive per-run traversal gate; never adopt a pre-existing directory."""
    def __init__(self):
        authorize()
        self.name = 'evote-election-'+secrets.token_hex(16)
        self.path = EXECUTION_BASE/self.name
        self.acl = None
        self.closed = False
        with trusted_directory(EXECUTION_BASE) as (base,chain):
            with closure_check('destination_create'):
                os.mkdir(self.name,0o700,dir_fd=base)
                created = os.stat(self.name,dir_fd=base,follow_symlinks=False)
                self.chain = chain+(directory_id(created),)
        try:
            self.verify()
        except BaseException as primary:
            try: self.remove()
            except BaseException as cleanup: primary.cleanup_failures = (cleanup,)
            raise

    def verify(self):
        with trusted_directory(self.path) as (fd,chain):
            with closure_check('parent_identity'):
                require(not self.closed and chain == self.chain, 'OWNERSHIP')
            with closure_check('parent_permissions'):
                require(stat.S_IMODE(os.fstat(fd).st_mode)==(0o700 if self.acl is None else 0o710),
                        'OWNERSHIP')
            with closure_check('parent_acl'):
                require('system.posix_acl_default' not in os.listxattr(fd), 'OWNERSHIP')
                if self.acl is not None:
                    require(os.getxattr(fd,'system.posix_acl_access') == self.acl, 'OWNERSHIP')

    def grant_traversal(self, accounts):
        self.verify()
        with closure_check('parent_acl'):
            require(self.acl is None and set(accounts)==set(SLOTS.values()), 'OWNERSHIP')
            users = sorted(uid for uid,_ in accounts.values())
            require(len(set(users))==len(accounts) and all(type(uid) is int and uid>0 for uid in users), 'OWNERSHIP')
            entries = ['user::rwx', *('user:'+str(uid)+':--x' for uid in users),
                       'group::---','mask::--x','other::---']
            # Use the already verified directory descriptor, not a new path lookup.
            with trusted_directory(self.path) as (fd,chain):
                require(chain == self.chain, 'OWNERSHIP')
                target = '/proc/self/fd/'+str(fd)
                options = dict(pass_fds=(fd,),env={'LANG':'C','PATH':'/usr/bin:/bin'},
                    stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=10)
                subprocess.run(['/usr/bin/setfacl','-n','--set='+','.join(entries),target],**options)
                actual = subprocess.run(['/usr/bin/getfacl','-cpn',target],**options)
                require(actual.stdout.decode('ascii').strip().splitlines()==entries, 'OWNERSHIP')
                self.acl = os.getxattr(fd,'system.posix_acl_access')
        self.verify()

    def remove(self):
        with closure_check('parent_cleanup'):
            with trusted_directory(EXECUTION_BASE) as (base,chain):
                info = os.stat(self.name,dir_fd=base,follow_symlinks=False)
                require(not self.closed and stat.S_ISDIR(info.st_mode) and info.st_uid==0
                        and chain+(directory_id(info),)==self.chain, 'OWNERSHIP')
                os.rmdir(self.name,dir_fd=base)  # Never recursive; unknown contents refuse.
                self.closed = True


class ExecutionClosure:
    """Exact root-owned public files outside runner home; no recursive removal."""
    def __init__(self, plan, signer, *, validation_assets=None):
        with closure_check('source_validation'):
            authorize(); validate_plan(plan)
        legacy_observation()
        self.parent = ExecutionParent()
        self.root = self.parent.path/'code'
        self.records, self.digests, self.closed = {}, {}, False
        try:
            with closure_check('destination_create'):
                with trusted_directory(self.parent.path) as (fd,chain):
                    require(chain == self.parent.chain, 'OWNERSHIP')
                    os.mkdir('code',0o700,dir_fd=fd)
                    self.records[self.root] = identity(self.root)
            print('PASS guarded_full_election checkpoint=execution_parent',flush=True)
            with closure_check('source_inventory'):
                tracked = subprocess.run(['git','-c','safe.directory='+str(ROOT),'ls-files','-z'],
                    cwd=ROOT,capture_output=True,check=True).stdout.decode().split('\0')
                sources = sorted(public_sources(tracked))
            with closure_check('source_copy'):
                for source in sources:
                    self.copy(source, self.root/'source'/source.relative_to(ROOT))
            with closure_check('source_binding'):
                validate_plan(plan)
                validate_plan(plan,root=self.root/'source')
            self.stage_runtime(signer)
            if validation_assets is not None: validation_assets(self)
            with closure_check('destination_permissions'):
                for path in reversed(tuple(self.records)):
                    if path.is_dir(): os.chmod(path, 0o555)
            with closure_check('closure_verify'):
                self.verify()
            print('PASS guarded_full_election checkpoint=source_staged',flush=True)
        except BaseException as primary:
            try: self.close()
            except BaseException as cleanup:
                primary.cleanup_failures = (cleanup,)
            raise

    def stage_runtime(self, signer):
        with closure_check('interpreter'):
            self.copy(Path(sys.executable).resolve(strict=True), self.root/'python/bin/python3', executable=True)
        with closure_check('stdlib'):
            self.tree(Path(sysconfig.get_path('stdlib')), self.root/'python/lib/python3.11',
                      exclude={'site-packages','__pycache__'})
        with closure_check('dependencies'):
            self.tree(Path(sysconfig.get_path('purelib')), self.root/'site', exclude={'__pycache__'})
        with closure_check('shared_library'):
            library = Path(sys.base_prefix)/'lib'/sysconfig.get_config_var('LDLIBRARY')
            resolved = library.resolve(strict=True)
            require(resolved.parent == library.parent.resolve(strict=True), 'SOURCE')
            for name in {library.name, resolved.name}:
                self.copy(resolved, self.root/'python/lib'/name)
        with closure_check('native_signer'):
            self.copy(Path(signer), self.root/'signer', executable=True)

    def probe(self, uid, gid):
        # No package, credentials, listener or broker is passed to the probe.
        with closure_check('service_access'):
            result = subprocess.run([str(self.root/'python/bin/python3'),'-I','-S','-B','-c',
                "import os,sys;sys.path[:0]=sys.argv[1:3];"
                "sys.exit(3) if os.geteuid()==0 or os.getgroups() or os.access('../..',os.R_OK|os.X_OK) or os.access('../..',os.W_OK) or not os.access('../signer',os.X_OK) else None;"
                "import ssl,psycopg,uvicorn,cryptography;from scripts.voting_tally_auth import BoundIssuance;"
                "from scripts.guarded_election_services import worker",
                str(self.root/'site'),str(self.root/'source')],
                cwd=self.root/'source',env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},
                user=uid,group=gid,extra_groups=[],umask=0o077,stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,check=False)
            require(result.returncode != 3, 'OWNERSHIP')
        with closure_check('runtime_imports'):
            require(result.returncode == 0, 'SOURCE')

    def directory(self, path):
        if path in self.records: return
        self.directory(path.parent)
        path.mkdir(mode=0o700); self.records[path] = identity(path)

    def copy(self, source, target, *, executable=False):
        # Pinned Node24 is ~127MB; the explicit public validation node slot is
        # bounded separately. All ordinary source/runtime files retain 64MB.
        limit=256*1024*1024 if target == self.root/'node' and executable else 64*1024*1024
        raw = read_source(source) if limit == 64*1024*1024 else read_source(source,limit=limit)
        digest = hashlib.sha256(raw).digest()
        mode = 0o555 if executable else 0o444
        self.directory(target.parent)
        fd = os.open(target, os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w+b') as stream:
            info = os.fstat(fd)
            created = info.st_dev,info.st_ino,stat.S_IFMT(info.st_mode)
            self.records[target] = created
            require(identity(target) == created, 'OWNERSHIP')
            require(stream.write(raw) == len(raw), 'SOURCE')
            stream.flush(); os.fsync(fd)
            os.fchmod(fd, mode)
            stream.seek(0)
            require(hashlib.sha256(stream.read(len(raw)+1)).digest() == digest, 'SOURCE')
            require(identity(target) == created, 'OWNERSHIP')
        self.digests[target] = digest, mode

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
        with closure_check('parent_identity'):
            self.parent.verify()
            require(not self.closed and self.root == self.parent.path/'code', 'OWNERSHIP')
        children = {}
        for path in self.records:
            if path != self.root: children.setdefault(path.parent,set()).add(path)
        for path, expected in self.records.items():
            require(identity(path) == expected, 'OWNERSHIP')
            if path.is_dir():
                require(set(path.iterdir()) == children.get(path,set()), 'OWNERSHIP')

    def verify(self):
        with closure_check('ownership'):
            self.ownership()
        with closure_check('permissions'):
            for path in self.records:
                require(stat.S_IMODE(path.stat().st_mode) == (self.digests[path][1] if path in self.digests else 0o555), 'OWNERSHIP')
        with closure_check('digest'):
            for path, (digest, _mode) in self.digests.items():
                limit=256*1024*1024 if path == self.root/'node' else 64*1024*1024
                raw=read_source(path) if limit == 64*1024*1024 else read_source(path,limit=limit)
                require(hashlib.sha256(raw).digest() == digest, 'SOURCE')

    def close(self):
        if self.closed: return
        with closure_check('closure_cleanup'):
            if not self.records:
                self.parent.remove()
                self.closed = True
                return
            self.ownership()
            for path in self.records:
                if path.is_dir(): os.chmod(path, 0o700)
            for path in reversed(tuple(self.records)):
                require(identity(path)==self.records[path], 'OWNERSHIP')
                if path.is_dir(): path.rmdir()
                else: path.unlink()
            self.parent.remove()
            self.closed = True


class Applications:
    """No adoption, numeric-PID signalling, Docker access or shared credentials."""
    def __init__(self, plan, transport, closure, journal, *, listen_ports=None, continuation=None):
        authorize(); validate_plan(plan); closure.verify()
        self.listen_ports = {} if listen_ports is None else dict(listen_ports)
        require(set(self.listen_ports) <= set(SLOTS) and all(type(port) is int and 0 < port < 65536
            for port in self.listen_ports.values()) and len(set(self.listen_ports.values())) == len(self.listen_ports),'CONFIG')
        self.launches = {}
        self.continuation = continuation
        self.transition_receipt = None
        with closure_check('accounts'):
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
        if closure.parent.acl is None:
            closure.parent.grant_traversal(self.accounts)
            closure.validation_accounts = dict(self.accounts)
        else:
            require(closure.validation_accounts == self.accounts,'OWNERSHIP')
            closure.parent.verify()
        for uid,gid in self.accounts.values():
            closure.probe(uid,gid)
        with closure_check('service_access'):
            nobody = pwd.getpwnam('nobody')
            require(nobody.pw_uid > 0 and nobody.pw_uid not in {u for u,_ in self.accounts.values()}, 'OWNERSHIP')
            denied = subprocess.run(['/usr/bin/test','-x',str(closure.parent.path)],
                user=nobody.pw_uid,group=nobody.pw_gid,extra_groups=[],cwd='/',
                env={'LANG':'C'},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,timeout=10)
            require(denied.returncode==1, 'OWNERSHIP')
        print('PASS guarded_full_election checkpoint=service_access',flush=True)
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
        if slot == 'admin_transitions': transition_start(config,self.continuation)
        require(config['plan'] == self.plan, 'IDENTITY')
        for role in SERVICES[service]['roles']:
            from deployment.local_demo_policy import ROLE_DATABASE
            self.containers.verify(ROLE_DATABASE[role])
        uid, gid = self.accounts[service]
        if slot == 'admin_transitions' and self.continuation is not None:
            self.continuation.reserve(config)  # Before sockets, subprocesses or private configuration.
        parent, channel = socket.socketpair()
        listener = socket.socket(); listener.bind(('127.0.0.1', self.listen_ports.get(slot,0))); listener.listen(64)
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
            self.listen_ports[slot] = listener.getsockname()[1]
            self.launches[slot] = config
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
            except BaseException as error: failures.append(teardown_failure(error,slot,'shutdown'))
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
                failures.append(teardown_failure(error,slot,'reader_completion'))
                continue
            before = len(failures)
            for release in (process.stdin.close, process.stdout.close, lambda: os.close(pidfd)):
                try: release()
                except BaseException as error: failures.append(teardown_failure(error,slot,'descriptor_release'))
            try:
                self.record('stopped' if expected and len(failures)==before else 'failed',ref)
            except BaseException as error: failures.append(teardown_failure(error,slot,'journal'))
            if len(failures)==before:
                del self.children[slot]; self.responses.pop(slot,None)
        if not self.children:
            try: self.registry.close()
            except BaseException as error: failures.append(teardown_failure(error,'controller','journal'))
        if failures:
            self.close_failure = LifecycleFailure(failures,preserve_resources=bool(self.children))
            raise self.close_failure
        config=getattr(self,'launches',{}).get('admin_transitions')
        if config is not None:
            contract=transition_contract(config)
            self.transition_receipt=TransitionContinuation(_CONTINUATION_KEY,contract['binding'],contract['stop'])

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
            slot = 'frontend' if frontend else 'browser'
            premature = process.poll() is not None and (frontend or process.returncode != 0)
            if premature: failures.append(teardown_failure(ReviewRefused('LIFECYCLE'),slot,slot+'_exit'))
            try:
                if pidfd is None:
                    process.stdin.close(); process.wait(timeout=5)
                elif ref is not None:
                    if process.poll() is None:
                        require(observe(ref.profile,ref.service,process.pid) == ref, 'OWNERSHIP')
                        require(process.poll() is None, 'LIFECYCLE')
                        signal.pidfd_send_signal(pidfd,signal.SIGTERM)
                        # Pinned Vite handles SIGTERM and exits 128+signum.
                        # Only after live identity verification and our pidfd signal.
                        code = process.wait(timeout=25)
                        require(code in (0,-signal.SIGTERM) or frontend and code==128+signal.SIGTERM, 'LIFECYCLE')
                    self.record('failed' if premature else 'stopped',ref)
                else:
                    # No private configuration was sent before ownership was
                    # recorded. The exclusive pidfd cannot target a reused PID.
                    process.stdin.close()
                    signal.pidfd_send_signal(pidfd,signal.SIGTERM); process.wait(timeout=25)
            except BaseException as error: failures.append(teardown_failure(error,slot,slot+'_exit'))
            preserve = process.poll() is None
            if not preserve:
                for action in (process.stdin.close,process.stdout.close):
                    try: action()
                    except BaseException as error: failures.append(teardown_failure(error,slot,'public_release'))
                if pidfd is not None:
                    try: os.close(pidfd)
                    except BaseException as error: failures.append(teardown_failure(error,slot,'public_release')); preserve = True
            if failures:
                failure = LifecycleFailure(failures,preserve_resources=preserve)
                if primary is not None:
                    primary.cleanup_failures = (*getattr(primary,'cleanup_failures',()),failure)
                    primary.preserve_resources = preserve or getattr(primary,'preserve_resources',False)
                else: raise failure


class InterruptedPublisher:
    """Private hosted Admin slot: roll back exactly the first OPEN and CLOSE RPCs."""
    def __init__(self, connect, election, digest, actor, *, checkpoint=None):
        from backend.admin.store import RAPublisherStore
        self.real = RAPublisherStore(connect)
        self.target = election, digest, actor
        self.failed = False
        self.step = 0
        self.prepared = False
        self.checkpoint = checkpoint
        if checkpoint is not None:
            require(checkpoint[0] in {'INITIAL','OPEN','COMPLETE'} and checkpoint in {('INITIAL','OPEN'),('OPEN','COMPLETE'),('COMPLETE','COMPLETE')},'LIFECYCLE')
            self.step = {'INITIAL':0,'OPEN':2,'COMPLETE':4}[checkpoint[0]]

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

    def verify_checkpoint(self):
        require(self.checkpoint is not None,'LIFECYCLE')
        expected={'OPEN':2,'COMPLETE':4}[self.checkpoint[1]]
        require(not self.failed and not self.prepared and self.step==expected,'LIFECYCLE')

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
        checkpoint=transition_contract(config) if slot=='admin_transitions' else None
        explicit_checkpoint=config.pop('transition_checkpoint',None)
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
                    publisher = InterruptedPublisher(connect,UUID(election),bytes.fromhex(digest),UUID(principal),
                        checkpoint=None if explicit_checkpoint is None else (checkpoint['start'],checkpoint['stop']))
                    resources.callback(publisher.verify_complete if explicit_checkpoint is None else publisher.verify_checkpoint)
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
