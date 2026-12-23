"""Hosted validation only: existing guarded election + retained-state maintenance.

No selectable database/VM target. Guest approval alone is a synthetic adapter;
source/crypto/filesystem/resource/SQL/ACL checks are real. Not VM evidence.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tarfile
import tempfile
import time
import pwd
import xml.etree.ElementTree as ET
from unittest.mock import patch
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from pydantic import SecretStr
import psycopg
from psycopg import sql
from deployment.local_demo_policy import canonical, fingerprint, require, ROLE_DATABASE, SERVICES
from deployment.local_runtime_custody import seal,unseal,Custody
from deployment.local_runtime_apps import key_ids
from deployment.local_runtime_database import connection_factory
from deployment import local_runtime_transition as transition
from scripts import guarded_full_election_e2e as gate
from deployment.local_demo_policy import new_plan

OLD='489af915698a0a2bd82c29ce836cd6f76ef383c6'
ALIAS_BASELINE_COMMIT='18be6a2d5b7edc3cdf8b609f396eebeaddc109ed'
ALIAS_BASELINE_SOURCE='scripts/guarded_full_election_e2e.py'
ALIAS_BASELINE_BLOB='589e7f608c594ebfb877c80671075d83d3012f53'
ALIAS_BASELINE_SHA256='a28b2fc631ef463a96ed9cefaf6acff7c92ce3874be78f82f1abfb718609697b'


def alias_baseline(path):
    from scripts.guarded_election_services import read_source
    import stat
    info=path.lstat()
    require(info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o444,'OWNERSHIP')
    raw=read_source(path,limit=131072)
    require(hashlib.sha256(raw).hexdigest()==ALIAS_BASELINE_SHA256,'SOURCE')
    return raw


def alias_baseline_blob():
    command=['git','-c','safe.directory='+str(ROOT)]
    blob=subprocess.run(command+['rev-parse',ALIAS_BASELINE_COMMIT+':'+ALIAS_BASELINE_SOURCE],cwd=ROOT,capture_output=True,check=True).stdout.decode().strip()
    require(blob==ALIAS_BASELINE_BLOB,'SOURCE')
    raw=subprocess.run(command+['cat-file','blob',blob],cwd=ROOT,capture_output=True,check=True).stdout
    require(len(raw)<=131072 and hashlib.sha256(raw).hexdigest()==ALIAS_BASELINE_SHA256,'SOURCE')
    return raw


def stage_alias_baseline(closure):
    raw=alias_baseline_blob()
    with tempfile.TemporaryDirectory(prefix='alias-baseline-',dir=closure.parent.path) as directory:
        path=Path(directory)/'baseline.py'
        with path.open('xb') as stream:stream.write(raw)
        closure.copy(path,closure.root/'alias-baseline.py')
    alias_baseline(closure.root/'alias-baseline.py')


def linux_environment(public):
    baseline=public/'alias-baseline.py'
    alias_baseline(baseline)
    return dict(os.environ,EVOTE_ALIAS_BASELINE_FILE=str(baseline),
        EVOTE_TRANSITION_OLD_SOURCE=str(public/'historical'),EVOTE_TRANSITION_NEW_SOURCE=str(public/'source'),
        EVOTE_FRONTEND_LINUX_NODE=str(public/'node'),EVOTE_TRANSITION_NATIVE_SIGNER=str(public/'signer'))



def linux_tests(node,signer):
    # Public-only duplicate with traversable ancestors for the unused numeric
    # frontend test UIDs. No private packages/evidence/custody copied here.
    closure=gate.ExecutionClosure(new_plan(),signer,validation_assets=assets(node))
    try:
        public=Path(tempfile.mkdtemp(prefix='evote-public-validation-',dir='/var/lib')); public.chmod(0o755)
        closure.verify()
        subprocess.run(['/usr/bin/cp','-a',str(closure.root)+'/.',str(public)],check=True)
        environment=linux_environment(public)
        result=public/'linux-results.xml'
        subprocess.run([str(public/'python/bin/python3'),'-I','-B','-m','pytest',
            'tests/test_local_runtime_transition.py','tests/test_runtime_review_corrections.py',
            'tests/test_guarded_frontend_startup.py','tests/test_release_compatibility.py',
            '-q','--tb=short','--junitxml='+str(result)],cwd=public/'source',env=environment,check=True)
        require(not ET.parse(result).findall('.//skipped'),'LIFECYCLE')
        print('PASS guarded_release checkpoint=linux_opt_in_zero_skips',flush=True)
        # Public synthetic export retained for runner disposal, no recursive
        # root cleanup or uploaded artifacts/private diagnostics.
    finally: closure.close()


def historical_tree(destination):
    raw=subprocess.run(['git','-c','safe.directory='+str(ROOT),'archive',OLD],cwd=ROOT,capture_output=True,check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for member in archive:
            name=Path(member.name)
            require(not name.is_absolute() and '..' not in name.parts and (member.isdir() or member.isfile()),'SOURCE')
            path=destination/name
            if member.isdir(): path.mkdir(parents=True,exist_ok=True)
            else:
                require(member.size <= 2_000_000,'SOURCE'); path.parent.mkdir(parents=True,exist_ok=True)
                with path.open('xb') as output: output.write(archive.extractfile(member).read())


def assets(node):
    def stage(closure):
        stage_alias_baseline(closure)
        tracked=subprocess.run(['git','-c','safe.directory='+str(ROOT),'ls-files','-z'],cwd=ROOT,capture_output=True,check=True).stdout.decode().split('\0')
        for name in filter(None,tracked):
            require(not Path(name).is_absolute() and '..' not in Path(name).parts,'SOURCE')
            target=closure.root/'source'/name
            if target not in closure.records: closure.copy(ROOT/name,target)
        with tempfile.TemporaryDirectory(prefix='old-source-',dir=closure.parent.path) as temp:
            historical_tree(Path(temp))
            closure.tree(Path(temp),closure.root/'historical',exclude=set())
        closure.copy(node,closure.root/'node',executable=True)
        closure.tree(closure.root/'site',closure.root/'python/lib/python3.11/site-packages',exclude={'__pycache__'})
        for root in ('source','historical'):
            closure.tree(ROOT/'frontend/node_modules',closure.root/root/'frontend/node_modules',exclude={'.bin','.vite','__pycache__'})
    return stage


def snapshot(setup,kind):
    """Hash ALL application tables and ACL/role metadata; never emit row contents."""
    observations=[]
    with setup(kind)() as conn:
        conn.rollback()
        conn.execute('SET TRANSACTION READ ONLY')
        conn.execute('SET LOCAL ROLE '+kind+'_owner')
        tables=conn.execute("SELECT n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='r' AND n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' ORDER BY 1,2").fetchall()
        for schema,table in tables:
            rows=conn.execute(sql.SQL('SELECT to_jsonb(t)::text FROM {}.{} t ORDER BY to_jsonb(t)::text').format(sql.Identifier(schema),sql.Identifier(table))).fetchall()
            observations.append((schema,table,rows))
        for query in (
            "SELECT oid,rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls FROM pg_roles ORDER BY oid",
            "SELECT roleid,member,grantor,admin_option,inherit_option,set_option FROM pg_auth_members ORDER BY roleid,member,grantor",
            "SELECT oid,datname,datdba,datacl::text,shobj_description(oid,'pg_database') FROM pg_database ORDER BY oid",
            "SELECT nspname,nspowner,nspacl::text FROM pg_namespace ORDER BY nspname",
            "SELECT c.oid,c.relowner,c.relacl::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' ORDER BY c.oid",
            "SELECT p.oid,p.proowner,p.proacl::text,p.proconfig FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname NOT LIKE 'pg_%' ORDER BY p.oid"):
            observations.append(conn.execute(query).fetchall())
    return hashlib.sha256(repr(observations).encode()).digest()


def identity_postgres_continuity(phase,context,operation):
    """Prepared hosted-fixture boundary, NOT a VM command or automatic migration.

    The reviewed fixture operation must stop/restart the same resources and run
    the actual identity ceremony/operator fixture. No default election ordering
    changes. Real SQL snapshots bracket the *whole* operation, not each step.
    This callable is deliberately not an arbitrary-command CLI facility.
    """
    gate.authorize()
    require(phase in {'OPEN','CLOSED','TALLIED','PUBLISHED'},'CONFIG')
    import pwd,grp
    setup=context['setup'];transport=context['transport'];source=transport.source
    def identities():
        values={}
        for kind in ('ra','voting'):
            source.verify_container(kind)
            endpoint=transport._collect(kind)
            volume=source.inspect('--type=volume',context['plan']['databases'][kind]['volume'])
            path=Path(volume['Mountpoint']);info=path.stat()
            values[kind]=dict(container=endpoint.container_id,network=endpoint.network_id,
                volume=volume,volume_inode=[info.st_dev,info.st_ino,info.st_uid,info.st_gid])
        return values
    def evidence():
        return {str(p):hashlib.sha256(p.read_bytes()).hexdigest() for folder in (context['evidence'],context['mirror']) for p in folder.iterdir()}
    # These are actual PostgreSQL observations, not JSON retained-state sentinels.
    election=context['apps'].launches['admin_transitions']['election_bundle']['manifest']['election_id']
    for kind,query in (('ra','SELECT count(*) FROM ra.blind_issuances WHERE election_id=%s'),('voting','SELECT count(*) FROM voting.accepted_ballots WHERE election_id=%s')):
        with setup(kind)() as conn:
            conn.rollback();conn.execute('SET TRANSACTION READ ONLY');conn.execute('SET LOCAL ROLE '+kind+'_owner')
            require(conn.execute(query,(election,)).fetchone()[0]>=2,'IDENTITY')
            if kind=='voting':require(conn.execute('SELECT status::text FROM voting.elections WHERE election_id=%s',(election,)).fetchone()==(phase,),'IDENTITY')
    before={kind:snapshot(setup,kind) for kind in ('ra','voting')};resources=identities();files=evidence()
    old=pwd.getpwnam('evote_voting');memberships=sorted(g.gr_gid for g in grp.getgrall() if old.pw_name in g.gr_mem)
    manager,name,python=operation()
    descriptor,plan,runtime=manager.verify(name,python)
    require(manager.identity_origin(name) is not None and manager.active()[0]==name,'IDENTITY')
    current=pwd.getpwnam('evote_voting')
    require(old.pw_uid!=current.pw_uid and old.pw_gid==current.pw_gid and old.pw_dir==current.pw_dir and old.pw_shell==current.pw_shell
        and sorted(g.gr_gid for g in grp.getgrall() if current.pw_name in g.gr_mem)==memberships
        and runtime['accounts']['voting']==[current.pw_uid,current.pw_gid],'IDENTITY')
    require(plan['identifiers']==context['plan']['identifiers'] and identities()==resources,'IDENTITY')
    require(all(snapshot(setup,kind)==value for kind,value in before.items()) and evidence()==files,'IDENTITY')
    # Applicable tally/publication verification remains in the surrounding
    # existing real-election journey; this checkpoint never substitutes for it.
    print('PASS guarded_release checkpoint=identity_fixture_'+phase,flush=True)
    return descriptor



# Diagnostic limits, not acceptance requirements. No commands or process control.
UID_SCAN_LIMIT=4096
UID_MATCH_LIMIT=64
UID_TIME_LIMIT=1.0
UID_ROLES=tuple(sorted(SERVICES))+('relay_ra','relay_voting')
UID_COUNTS=('matches','zombie','non_zombie','unknown_state','ra_namespace','voting_namespace',
    'other_namespace','unknown_namespace','identity_mapped','remapped','unknown_mapping')


def _uid_read(path,limit=16384):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        raw=os.read(fd,limit+1)
        if len(raw)>limit:raise ValueError()
        return raw.decode('ascii')
    finally:os.close(fd)


def _uid_sample(pid,proc=Path('/proc')):
    """Stable PID/start/real-UID sample; unavailable namespace data stays unknown."""
    if type(pid) is not int or not 0<pid<2**31:return None
    folder=proc/str(pid)
    try:
        def status():
            lines=_uid_read(folder/'status').splitlines()
            uid=int(next(v for v in lines if v.startswith('Uid:')).split()[1])
            state=next(v for v in lines if v.startswith('State:')).split()[1]
            return uid,state
        def ticks():return int(_uid_read(folder/'stat',8192).rsplit(')',1)[1].split()[19])
        before=ticks();uid,state=status()
        try:
            def namespaces():
                values=[]
                for name in ('pid','user'):
                    value=(folder/'ns'/name).stat();values.append((value.st_dev,value.st_ino))
                return tuple(values)
            ns=namespaces();mapping=_uid_read(folder/'uid_map',4096)
            if namespaces()!=ns or _uid_read(folder/'uid_map',4096)!=mapping:return None
        except (OSError,ValueError,UnicodeError):ns=None;mapping=None
        after_uid,after_state=status()
        if ticks()!=before or after_uid!=uid:return None
        return dict(start=before,uid=uid,state=after_state,pidns=None if ns is None else ns[0],
            userns=None if ns is None else ns[1],mapping=mapping)
    except (OSError,ValueError,UnicodeError,IndexError,StopIteration):return None


def _uid_verification_floor():
    try:return int(time.clock_gettime(time.CLOCK_BOOTTIME)*os.sysconf('SC_CLK_TCK'))
    except Exception:return None


def _uid_anchors(endpoints,proc=Path('/proc'),before=None):
    """Passive anchors taken immediately after existing endpoint verification."""
    try:
        if type(before) is not int or before<=0:return None
        result={'boot':_uid_read(proc/'sys/kernel/random/boot_id',128).strip()}
        for kind in ('ra','voting'):
            endpoint=json.loads(endpoints[kind]);pid=endpoint['container_pid']
            sample=_uid_sample(pid,proc)
            # Refuse anchors created during/after verification, including the
            # ambiguous equality tick: PID reuse must not claim ownership.
            if type(sample) is not dict or type(sample.get('start')) is not int or sample['start']>=before:sample=None
            result[kind]=(pid,dict(sample) if type(sample) is dict else None)
        return result
    except Exception:return None


def _uid_mapping(value):
    try:
        if type(value) is not str:return 'unknown_mapping'
        rows=[tuple(int(n) for n in line.split()) for line in value.splitlines()]
        if not rows or len(rows)>32 or any(len(row)!=3 or min(row)<0 or row[2]==0 for row in rows):return 'unknown_mapping'
        return 'identity_mapped' if all(a==b for a,b,_ in rows) else 'remapped'
    except (ValueError,TypeError):return 'unknown_mapping'


def _uid_safe_report(value):
    """Final output boundary: never trust observation keys, categories or counts."""
    def count(v,limit):return min(max(v,0),limit) if type(v) is int else 0
    if type(value) is not dict:value={}
    state=value.get('completeness')
    result=dict(completeness=state if type(state) is str and state in {'complete','partial','unknown'} else 'unknown',
        scanned=count(value.get('scanned'),UID_SCAN_LIMIT),matches=count(value.get('matches'),UID_MATCH_LIMIT),
        unknown_processes=count(value.get('unknown_processes'),UID_MATCH_LIMIT),
        executable_identity='not_observed',roles=[])
    rows=value.get('roles',{})
    if type(rows) is dict:
        for role in UID_ROLES:
            row=rows.get(role)
            if type(row) is dict:
                result['roles'].append(dict(role=role,**{key:count(row.get(key),UID_MATCH_LIMIT) for key in UID_COUNTS}))
    return result


def _uid_observe(runtime,anchors,proc=Path('/proc')):
    result=dict(completeness='complete',scanned=0,matches=0,unknown_processes=0,roles={})
    deadline=time.monotonic()+UID_TIME_LIMIT
    try:
        roles={}
        for role in UID_ROLES:
            accounts=runtime.get('relay_accounts',{}) if role.startswith('relay_') else runtime.get('accounts',{})
            key=role[6:] if role.startswith('relay_') else role
            pair=accounts.get(key) if type(accounts) is dict else None
            if type(pair) in (list,tuple) and len(pair)==2 and type(pair[0]) is int and pair[0]>0:roles[role]=pair[0]
        verified={}
        if type(anchors) is dict and anchors.get('boot')==_uid_read(proc/'sys/kernel/random/boot_id',128).strip():
            for kind in ('ra','voting'):
                pid,prior=anchors[kind];current=_uid_sample(pid,proc)
                fields=('start','uid','pidns','userns','mapping')
                if type(prior) is dict and type(current) is dict and current.get('pidns') is not None and all(current.get(k)==prior.get(k) for k in fields):verified[kind]=current['pidns']
        stable_anchors=len(verified)==2 and verified['ra']!=verified['voting']
        if not stable_anchors:result['completeness']='partial'
        with os.scandir(proc) as entries:
            for entry in entries:
                if not entry.name.isdigit():continue
                if result['scanned']>=UID_SCAN_LIMIT or result['matches']>=UID_MATCH_LIMIT or time.monotonic()>=deadline:
                    result['completeness']='partial';break
                pid=int(entry.name)
                if pid==os.getpid():continue
                result['scanned']+=1
                sample=_uid_sample(pid,proc)
                if sample is None:
                    result['unknown_processes']+=1;result['completeness']='partial';continue
                matched=[role for role,uid in roles.items() if uid==sample['uid']]
                if not matched:continue
                result['matches']+=1
                namespace='unknown_namespace'
                if stable_anchors and sample['pidns'] is not None:
                    namespace='ra_namespace' if sample['pidns']==verified['ra'] else 'voting_namespace' if sample['pidns']==verified['voting'] else 'other_namespace'
                mapping=_uid_mapping(sample['mapping'])
                state='zombie' if sample['state']=='Z' else 'non_zombie' if sample['state'] in {'R','S','D','T','t','I','X','x','P','W'} else 'unknown_state'
                if namespace=='unknown_namespace' or mapping=='unknown_mapping' or state=='unknown_state':result['completeness']='partial'
                for role in matched:
                    row=result['roles'].setdefault(role,{key:0 for key in UID_COUNTS})
                    for key in ('matches',namespace,mapping,state):row[key]+=1
        # Invalidate namespace claims if an approved anchor changed during scanning.
        if stable_anchors:
            for kind in ('ra','voting'):
                pid,prior=anchors[kind];current=_uid_sample(pid,proc)
                if current is None or any(current.get(k)!=prior.get(k) for k in ('start','uid','pidns','userns','mapping')):
                    result['completeness']='partial'
                    for row in result['roles'].values():
                        row['unknown_namespace']=row['matches']
                        for key in ('ra_namespace','voting_namespace','other_namespace'):row[key]=0
                    break
    except Exception:
        result['completeness']='unknown'
        for row in result['roles'].values():
            row['unknown_namespace']=row['matches']
            for key in ('ra_namespace','voting_namespace','other_namespace'):row[key]=0
    return _uid_safe_report(result)


def _uid_refusal_evidence(error,runtime,anchors):
    """Best effort only. The caller must rethrow the original refusal."""
    related=False
    try:
        detail=transition.refusal_details(error)
        if detail['refusal_code']!='LIFECYCLE' or detail['check']!='quiescence_live_service_uid':return
        related=True
        report=_uid_observe(runtime,anchors)
        # Re-filter even injected observer results; no arbitrary output is emitted.
        rows={row['role']:row for row in report.get('roles',[]) if type(row) is dict and type(row.get('role')) is str and row['role'] in UID_ROLES}
        safe=_uid_safe_report(dict(report,roles=rows))
        print('INFO guarded_uid_origin '+json.dumps(safe,sort_keys=True,separators=(',',':')),flush=True)
    except BaseException:
        if not related:return
        try:print('INFO guarded_uid_origin {"completeness":"unknown"}',flush=True)
        except BaseException:pass



NATIVE_STEPS=frozenset({'fixture_setup','eligibility','eligibility_services','eligibility_postgres','complete','cold_stop','overlap_setup','overlap_refusal','identity',
    'restart','activation','incompatible_rollback','rollback','continuity','cleanup'})


def native_step(label,operation):
    require(label in NATIVE_STEPS,'CONFIG')
    try:result=operation()
    except BaseException as error:
        # Never serialize errors, private controller values or subprocess output.
        error.preserve_resources=True
        try:
            if getattr(error,'native_reported',False) is not True:
                print('FAIL guarded_identity_native operation='+label+' exception_kind='+gate.exception_kind(error)
                    +' refusal_code='+transition.refusal_details(error)['refusal_code'],flush=True)
                error.native_reported=True
        except BaseException:pass
        raise
    print('PASS guarded_identity_native operation='+label,flush=True)
    return result


def managed_fixture_lifecycle(manager,python,action,password,*,refusal=False):
    """Gate precedes selection; child inherits it, never double-acquires it."""
    require(action in {'run','start-containers','stop-containers'} and (not refusal or action=='run'),'CONFIG')
    with manager.locked(controller=False) as gate_fd:
        return managed_fixture_locked(manager,python,action,password,gate_fd,refusal=refusal)


def managed_fixture_locked(manager,python,action,password,gate_fd,*,refusal=False):
    """Actual selected controller, real PTY, private in-memory input only."""
    import pty,select,signal,termios
    _,plan,_=manager.verify(manager.active()[0],python)
    pid,channel=pty.fork()
    if pid==0:
        collision=[False]
        def observe(frame,event,arg):
            # Passive exception evidence from the actual guard. An unrelated
            # OWNERSHIP refusal must not satisfy this regression checkpoint.
            if frame.f_code is transition.runtime_isolation.__code__ and event=='exception':
                value=arg[1];local=frame.f_locals
                if isinstance(value,transition.ReviewRefused) and value.code=='OWNERSHIP' and {'uids','gids','accounts'}<=set(local):
                    accounts=local['accounts']
                    collision[0]=bool(set(local['uids'])&{a[0] for a in accounts.values()}
                        or set(local['gids'])&{a[1] for a in accounts.values()})
            return observe
        try:
            if refusal:sys.settrace(observe)
            try:status=manager.launch(python,gate_fd,action)
            finally:sys.settrace(None)
            os._exit(0 if status==0 else 2)
        except transition.ReviewRefused as error:
            if refusal and error.code=='OWNERSHIP' and collision[0]:
                os.write(1,b'EXPECTED_ISOLATION_REFUSAL\n');os._exit(42)
            os._exit(2)
        except BaseException:os._exit(2)
    pidfd=os.pidfd_open(pid);reaped=False;buffer=bytearray();confirmed=False;secret=False
    deadline=time.monotonic()+240
    try:
        while time.monotonic()<deadline:
            ready=select.select([channel],[],[],.25)[0]
            if ready:
                try:data=os.read(channel,4096)
                except OSError:data=b''
                buffer.extend(data);require(len(buffer)<=65536,'CONFIG')
                if not refusal and not confirmed and b'Type ' in buffer and b': ' in buffer:
                    word=action.split('-')[0].upper()+' OWNED DEMO CONTAINERS '+fingerprint(plan)
                    require(word.encode() in buffer,'APPROVAL_REQUIRED')
                    os.write(channel,word.encode()+b'\n');confirmed=True
                if not refusal and not secret and b'Custody passphrase: ' in buffer:
                    require(confirmed and not termios.tcgetattr(channel)[3]&termios.ECHO,'OWNERSHIP')
                    os.write(channel,password.get_secret_value().encode()+b'\n');secret=True
            child,status=os.waitpid(pid,os.WNOHANG)
            if child:
                reaped=True
                if refusal:
                    require(os.waitstatus_to_exitcode(status)==42 and b'EXPECTED_ISOLATION_REFUSAL' in buffer,'LIFECYCLE')
                else:
                    if os.waitstatus_to_exitcode(status)!=0:
                        import re
                        codes=re.findall(rb'REFUSED local_runtime code=([A-Z_]+)',bytes(buffer))
                        code=codes[-1].decode('ascii') if codes else 'LIFECYCLE'
                        raise transition.ReviewRefused(code if code in transition.CODES else 'LIFECYCLE')
                    require(confirmed and secret,'LIFECYCLE')
                return
        require(False,'LIFECYCLE')
    finally:
        buffer.clear()
        if not reaped:
            # Only this exclusively created launcher is signalled. Its inherited
            # gate remains held until the selected controller is reaped.
            try:signal.pidfd_send_signal(pidfd,signal.SIGTERM)
            except ProcessLookupError:pass
            os.waitpid(pid,0)
        os.close(pidfd);os.close(channel)



def wait_native_postgres_identity(manager,python):
    # Readiness only, never admission. The subsequent manager run/isolation
    # operation reobserves everything independently. Do not retry ownership
    # metadata failures or perform any repair/start/restart here.
    deadline=time.monotonic()+90;baseline=None
    while time.monotonic()<deadline:
        boundary=manager.boundary(manager.active()[0],python,live=True)
        require(set(boundary['containers'])=={'ra','voting'},'IDENTITY')
        observed=canonical(boundary)
        if baseline is None:baseline=observed
        require(observed==baseline,'IDENTITY')
        samples=[]
        try:
            for value in boundary['containers'].values():samples.append(transition.process_identity(value['pid']))
        except transition.ReviewRefused:
            time.sleep(.1);continue  # A raced observation cannot authorize anything.
        require(all(set(sample['uids']) in ({0},{999}) for sample in samples),'IDENTITY')
        if all(set(sample['uids'])=={999} for sample in samples):
            transition.database_identity(boundary,live=True)
            return
        time.sleep(.1)
    require(False,'LIFECYCLE')


class NativeIdentityFixture:
    """CI-owned account fixture. Never selectable for a VM or arbitrary account."""
    def __init__(self,context):
        gate.authorize()
        from scripts.guarded_election_services import fixture_accounts,fixture_host_snapshot,fixture_select
        self.c=context;self.transport=context['transport'];self.cap=context['lifecycle_bootstrap']
        require(isinstance(self.cap,gate.guarded.RetainedLifecycleBootstrap),'ROLE')
        import fcntl,stat
        self.account_lock=os.open('/run/evote-hosted-identity.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        info=os.fstat(self.account_lock)
        require(info.st_uid==0 and info.st_nlink==1 and stat.S_ISREG(info.st_mode)
            and stat.S_IMODE(info.st_mode)==0o600,'OWNERSHIP')
        fcntl.flock(self.account_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.accounts=fixture_accounts();self.original=self.accounts['voting']
        self.new_uid=fixture_select(*fixture_host_snapshot())['voting']
        self.closure=gate.ExecutionClosure(context['plan'],context['closure'].root/'signer',
            validation_assets=assets(context['closure'].root/'node'))
        self.python=self.closure.root/'python/bin/python3';self.managers=[];self.changed=False
        self.root=context['directory']/'native-identity';self.root.mkdir(mode=0o700)
        self.password=SecretStr(secrets.token_urlsafe(48))
        self.old=transition.identity(self.closure.root/'historical',OLD)
        self.new=transition.identity(self.closure.root/'source',os.environ['GITHUB_SHA'])
        self.plan=transition.probe(self.old,self.python,'build',identifiers=context['plan']['identifiers'])
        self.runtime=None;self.manager=None

    def relay(self,start):
        for kind in (('ra','voting') if start else ('voting','ra')):
            (self.transport.start_one if start else self.transport.stop_one)(kind)

    def setup(self,name,action='start-containers'):
        import grp
        base=self.root/name;base.mkdir(mode=0o700)
        registry=base/'registry';registry.mkdir(mode=0o700)
        store=base/'generations';store.mkdir(mode=0o700)
        inputs=base/'inputs';inputs.mkdir(mode=0o700)
        manager=transition.Generations(store,registry);self.managers.append(manager)
        leaf=base/('evote-local-'+self.plan['identifiers']['profile'].replace('-',''));leaf.mkdir(mode=0o700)
        runtime=dict(approval=dict(plan_digest=fingerprint(self.plan),
            machine_id=Path('/etc/machine-id').read_text().strip(),
            product_uuid=Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower(),
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            host_review='APPROVED dedicated VM; no shares; no host DB forwarding; dedicated pinned SSH'),
            containers=dict(self.transport.ids),accounts={k:[pwd.getpwnam('evote_'+k).pw_uid,pwd.getpwnam('evote_'+k).pw_gid] for k in SERVICES},
            relay_accounts={k:list(self.accounts['relay_'+k]) for k in ('ra','voting')},
            custody_directory=str(leaf),registry_directory=str(registry),tally_evidence=str(self.c['evidence']),publisher_evidence=str(self.c['mirror']),
            python=str(self.python),python_digest=transition.digest(self.python.read_bytes()),
            node=str(self.closure.root/'node'),node_digest=transition.digest((self.closure.root/'node').read_bytes()),
            signer=str(self.closure.root/'signer'),signer_digest=transition.digest((self.closure.root/'signer').read_bytes()))
        payload=json.loads(canonical(self.c['payload']))
        payload['setup']={k:v for k,v in self.c['custody_setup'].items() if k not in {'ra_bootstrap','voting_bootstrap'}}
        for role in ('ra_migrator_login','voting_migrator_login','ra_service_login'):
            payload['setup'][role]=self.c['passwords'][role].get_secret_value()
        cipher=self.cap.sealed_custody(self.plan,self.transport.ids,payload,self.password,action=action,
            confirmation=action.split('-')[0].upper()+' OWNED DEMO CONTAINERS '+fingerprint(self.plan))
        for path,raw in ((leaf/'custody.enc',cipher),(inputs/'evote-local-demo-plan.json',canonical(self.plan)),
            (inputs/'evote-local-runtime.json',canonical(runtime))):
            manager.write(path,raw)
        public=Custody.public_inventory(payload);ids=key_ids(self.plan)
        for filename,value in {'public-key-fingerprints.json':public,'public-trust.json':dict(authority=public['manifest_signing']['pin'],
            evidence=public['evidence_signing']['pin'],evidence_key_id=ids['evidence'],publication=public['publication_signing']['pin'],publication_key_id=ids['publication'])}.items():
            manager.write(registry/filename,canonical(value))
        payload.clear()
        with manager.locked():
            request=manager.describe('ENROLL',self.python,release=self.old,plan_path=inputs/'evote-local-demo-plan.json',runtime_path=inputs/'evote-local-runtime.json')
            name=manager.enroll(self.old,inputs/'evote-local-demo-plan.json',inputs/'evote-local-runtime.json',self.python,self.password,
                'ENROLL '+transition.digest(canonical(request)))
        return manager,name,runtime

    def lifecycle(self,action,refusal=False):
        managed_fixture_lifecycle(self.manager,self.python,action,self.password,refusal=refusal)
        if action=='start-containers':wait_native_postgres_identity(self.manager,self.python)
        elif action=='stop-containers':
            self.manager.boundary(self.manager.active()[0],self.python,live=False)

    def uid_change(self,expected,new):
        gate.authorize()
        require(type(expected) is int and type(new) is int and 0<new<2**32-1 and expected!=new,'IDENTITY')
        from scripts.guarded_election_services import fixture_accounts
        current=fixture_accounts()
        require(current['voting']==(expected,self.original[1]) and
            all(current[k]==v for k,v in self.accounts.items() if k!='voting'),'IDENTITY')
        require(not any(p.pw_uid==new for p in pwd.getpwall()),'IDENTITY')
        result=subprocess.run(['/usr/sbin/usermod','--uid',str(new),'evote_voting'],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,cwd='/',
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8'})
        require(result.returncode==0,'OWNERSHIP');self.changed=True
        current=fixture_accounts()
        require(current['voting']==(new,self.original[1]) and
            all(current[k]==v for k,v in self.accounts.items() if k!='voting'),'IDENTITY')

    def review(self,runtime):
        procedure=transition.digest(canonical(dict(version=1,binary=transition.digest(
            transition.bounded_bytes('/usr/sbin/usermod',1000000)),
            argv=['/usr/sbin/usermod','--uid',str(self.new_uid),'evote_voting'])))
        review=dict(ack=transition.IDENTITY_REVIEW,mounts=transition.digest(transition.bounded_bytes('/proc/self/mountinfo',1000000)),
            procedure=procedure,scope=['local-nss','all-visible-filesystem-metadata-acls','proc-identities','systemd-cron','no-opaque-account-resources'])
        path=self.root/'host-review.json'
        self.manager.write(path,canonical(review))
        return path

    def operate(self):
        self.stage='eligibility'
        # Close old workers and their registered public traversal ACL before
        # evaluating eligibility. The election/evidence directory is retained.
        self.c['apps'].close();self.c['closure'].close();self.relay(False)
        self.manager,_,self.runtime=self.setup('eligibility',action='stop-containers')
        name,_=self.manager.active()
        transition.runtime_isolation(self.runtime,self.manager.boundary(name,self.python,live=True),live=True)
        native_step('cold_stop',lambda:self.lifecycle('stop-containers'))
        profile=self.review(self.runtime)
        with self.manager.locked():
            boundary=self.manager.boundary(self.manager.active()[0],self.python,live=False)
            # Both the original fixture UID and the verified pinned DB UID must
            # have no unrelated ownership/ACL/resource state before test setup.
            native_step('eligibility_services',lambda:transition.identity_evidence(
                self.runtime,boundary,self.new_uid,self.original[0],profile,self.manager.root))
            native_step('eligibility_postgres',lambda:transition.identity_evidence(
                self.runtime,boundary,self.new_uid,999,profile,self.manager.root))
            require(not any(entry.pw_uid==999 for entry in pwd.getpwall()),'IDENTITY')
            native_step('eligibility',lambda:None)
            self.uid_change(self.original[0],999)
        self.manager,origin,self.runtime=self.setup('overlap')
        native_step('overlap_setup',lambda:self.lifecycle('start-containers'))
        native_step('overlap_refusal',lambda:self.lifecycle('run',refusal=True))
        native_step('cold_stop',lambda:self.lifecycle('stop-containers'))
        before_plan=transition.private_read(self.manager.path(origin)/'evote-local-demo-plan.json')
        _,_,origin_runtime=self.manager.verify(origin,self.python)
        before_cipher=transition.private_read(Path(origin_runtime['custody_directory'])/'custody.enc')
        self.stage='identity'
        with self.manager.locked(identity_transaction=True):
            request,evidence=self.manager.identity_begin_request(self.python,self.new_uid,profile)
            transaction=self.manager.identity_begin(self.python,request,evidence,'IDENTITY_BEGIN '+transition.digest(canonical(request)))
            self.uid_change(999,self.new_uid)
            request,evidence=self.manager.identity_commit_request(self.python,transaction)
            identity=self.manager.identity_commit(self.python,request,evidence,'IDENTITY_COMMIT '+transition.digest(canonical(request)))
            descriptor,_,runtime=self.manager.verify(identity,self.python)
            require(descriptor['schema']==2 and self.manager.identity_origin(identity)==identity
                and transition.private_read(self.manager.path(identity)/'evote-local-demo-plan.json')==before_plan
                and transition.private_read(Path(runtime['custody_directory'])/'custody.enc')==before_cipher,'IDENTITY')
        native_step('identity',lambda:None)
        native_step('restart',lambda:self.lifecycle('start-containers'))
        self.relay(True);self.compare()
        for action in ('activation','rollback'):
            self.stage=action
            self.relay(False)
            with self.manager.locked():
                if action=='activation':
                    req=self.manager.describe('PREPARE',self.python,release=self.new)
                    target=self.manager.prepare(self.new,self.python,self.password,'PREPARE '+transition.digest(canonical(req)))
                    req=self.manager.describe('ACTIVATE',self.python,name=target)
                    self.manager.switch(target,self.python,self.password,'ACTIVATE '+transition.digest(canonical(req)))
                    # A correctly confirmed request still cannot roll back to
                    # the incompatible pre-remediation UID generation.
                    active_before=self.manager.active()[0]
                    invalid=self.manager.describe('ROLLBACK',self.python,name=origin)
                    try:
                        self.manager.switch(origin,self.python,self.password,
                            'ROLLBACK '+transition.digest(canonical(invalid)),rollback=True)
                    except transition.ReviewRefused as error:require(error.code in {'LIFECYCLE','IDENTITY'},'IDENTITY')
                    else:require(False,'IDENTITY')
                    require(self.manager.active()[0]==active_before,'IDENTITY')
                    native_step('incompatible_rollback',lambda:None)
                else:
                    req=self.manager.describe('ROLLBACK',self.python,name=identity)
                    self.manager.switch(identity,self.python,self.password,'ROLLBACK '+transition.digest(canonical(req)),rollback=True)
            self.relay(True);self.compare();native_step(action,lambda:None)
        self.stage='continuity'
        return self.manager,self.manager.active()[0],self.python

    def resource_state(self):
        values={}
        for kind in ('ra','voting'):
            self.transport.source.verify_container(kind)
            endpoint=self.transport._collect(kind)
            volume=self.transport.source.inspect('--type=volume',self.c['plan']['databases'][kind]['volume'])
            info=Path(volume['Mountpoint']).stat()
            values[kind]=dict(container=endpoint.container_id,network=endpoint.network_id,volume=volume,
                inode=[info.st_dev,info.st_ino,info.st_uid,info.st_gid])
        return values

    def evidence_state(self):
        return {str(path):hashlib.sha256(path.read_bytes()).hexdigest()
            for folder in (self.c['evidence'],self.c['mirror']) for path in folder.iterdir()}

    def compare(self):
        # Wait only for expected server startup before the strict credential
        # and SQL oracle. Bad authentication is not a readiness condition.
        for kind in ('ra','voting'):
            deadline=time.monotonic()+90
            while True:
                self.transport.verify(kind)
                try:
                    with self.c['setup'](kind)() as conn:
                        conn.rollback();conn.execute('SET TRANSACTION READ ONLY');conn.execute('SELECT 1')
                    break
                except psycopg.OperationalError as error:
                    pg=getattr(error,'pgconn',None)
                    require(error.sqlstate in {None,'57P03'} and pg is not None
                        and not pg.used_password and time.monotonic()<deadline,'LIFECYCLE')
                    time.sleep(.25)
        self.cap.verify_started(self.c['plan'],self.transport.ids,
            confirmation='START OWNED DEMO CONTAINERS '+fingerprint(self.c['plan']))
        for service,spec in SERVICES.items():
            for role in spec['roles']:
                kind=ROLE_DATABASE[role]
                factory=connection_factory(self.c['plan'],service,role,self.c['passwords'][role],
                    boundary=lambda kind=kind:self.transport.verify(kind))
                with factory():pass
        require(self.resource_state()==self.resources and self.evidence_state()==self.files,'IDENTITY')
        require(all(snapshot(self.c['setup'],kind)==value for kind,value in self.before.items()),'IDENTITY')
        name,_=self.manager.active();_,_,runtime=self.manager.verify(name,self.python)
        transition.runtime_isolation(runtime,self.manager.boundary(name,self.python,live=True),live=True)

    def run(self):
        self.stage='continuity'
        try:
            self.before={k:snapshot(self.c['setup'],k) for k in ('ra','voting')}
            self.resources=self.resource_state();self.files=self.evidence_state()
            result=identity_postgres_continuity('PUBLISHED',self.c,self.operate)
            native_step('continuity',lambda:None)
            self.stage='cleanup'
            self.relay(False)
            self.lifecycle('stop-containers')
            name,_=self.manager.active();_,_,runtime=self.manager.verify(name,self.python)
            transition.quiescent(runtime)
            require(pwd.getpwnam('evote_voting').pw_uid==self.new_uid,'IDENTITY')
            return result
        except BaseException as error:
            error.preserve_resources=True
            try:
                if getattr(error,'native_reported',False) is not True:
                    print('FAIL guarded_identity_native operation='+self.stage+' exception_kind='+gate.exception_kind(error)
                        +' refusal_code='+transition.refusal_details(error)['refusal_code'],flush=True)
                    error.native_reported=True
            except BaseException:pass
            raise
        finally:
            primary=sys.exc_info()[1];cleanup_failure=None
            for manager in self.managers:
                try:manager.close()
                except BaseException as cleanup:
                    if primary is not None:primary.cleanup_failures=(*getattr(primary,'cleanup_failures',()),cleanup)
                    elif cleanup_failure is None:cleanup_failure=cleanup
                    else:cleanup_failure.cleanup_failures=(*getattr(cleanup_failure,'cleanup_failures',()),cleanup)
            # No account reversal or unbound account deletion.
            if getattr(self,'account_lock',None) is not None:
                try:os.close(self.account_lock)
                except BaseException as cleanup:
                    if primary is not None:primary.cleanup_failures=(*getattr(primary,'cleanup_failures',()),cleanup)
                    elif cleanup_failure is None:cleanup_failure=cleanup
                self.account_lock=None
            if primary is None and cleanup_failure is None:native_step('cleanup',self.closure.close)
            if primary is None and cleanup_failure is not None:
                cleanup_failure.preserve_resources=True
                raise cleanup_failure


class Continuity:
    def __init__(self):
        self.phases=[];self.diagnostics=gate.MaintenanceDiagnostics();self.native_complete=False

    def finish(self,**context):
        require(self.phases==['OPEN','CLOSED','TALLIED','PUBLISHED'] and not self.native_complete,'LIFECYCLE')
        fixture=native_step('fixture_setup',lambda:NativeIdentityFixture(context))
        native_step('complete',fixture.run)
        self.native_complete=True

    def __call__(self,phase,**c):
        require(phase in {'OPEN','CLOSED','TALLIED','PUBLISHED'},'CONFIG')
        plan,apps,transport=c['plan'],c['apps'],c['transport']
        launches,ports=dict(apps.launches),dict(apps.listen_ports)
        with self.diagnostics.operation(phase,'application_shutdown'):
            apps.close()
            receipt=apps.transition_receipt
            from scripts.guarded_election_services import transition_resume
            launches=transition_resume(launches,receipt,phase)
        before={kind:self.diagnostics.call(phase,'snapshot_'+kind,snapshot,c['setup'],kind) for kind in ('ra','voting')}
        with self.diagnostics.operation(phase,'endpoints'):
            origin_floor=_uid_verification_floor()
            endpoints={kind:canonical(vars(transport._collect(kind))) for kind in ('ra','voting')}
            origin_anchors=_uid_anchors(endpoints,before=origin_floor)
        with self.diagnostics.operation(phase,'evidence'):
            artifacts={str(p):p.read_bytes() for directory in (c['evidence'],c['mirror']) for p in directory.iterdir()}
        with self.diagnostics.operation(phase,'relay_shutdown'):
            for kind in ('voting','ra'): transport.stop_one(kind)
        with self.diagnostics.operation(phase,'fixtures'):
            private=c['directory']/('maintenance-'+phase); private.mkdir(mode=0o700)
        with self.diagnostics.operation(phase,'registry'):
            registry=private/'registry'; registry.mkdir(mode=0o700)
        with self.diagnostics.operation(phase,'generations'):
            store=private/'generations'; store.mkdir(mode=0o700)
        closure=c['closure']; python=closure.root/'python/bin/python3'
        with self.diagnostics.operation(phase,'historical_identity'):
            old=transition.identity(closure.root/'historical',OLD)
        with self.diagnostics.operation(phase,'candidate_identity'):
            new=transition.identity(closure.root/'source',os.environ['GITHUB_SHA'])
        with self.diagnostics.operation(phase,'historical_plan'):
            old_plan=transition.probe(old,python,'build',identifiers=plan['identifiers'])
        with self.diagnostics.operation(phase,'fixtures'):
            review=private/'review'; review.mkdir(mode=0o700)
        with self.diagnostics.operation(phase,'historical_plan'):
            old_path=review/'evote-local-demo-plan.json'; old_path.write_bytes(canonical(old_plan)); old_path.chmod(0o600)
        with self.diagnostics.operation(phase,'runtime_contract'):
            runtime=dict(approval=dict(plan_digest=fingerprint(old_plan),machine_id='a'*32,product_uuid=str(uuid4()),boot_id=str(uuid4()),
                host_review='APPROVED dedicated VM; no shares; no host DB forwarding; dedicated pinned SSH'),
                containers=dict(transport.ids),accounts={name:[pwd.getpwnam('evote_'+name).pw_uid,pwd.getpwnam('evote_'+name).pw_gid] for name in SERVICES},
                relay_accounts={kind:[pwd.getpwnam('evote_relay_'+kind).pw_uid,pwd.getpwnam('evote_relay_'+kind).pw_gid] for kind in ('ra','voting')},custody_directory=str(private/('evote-local-'+plan['identifiers']['profile'].replace('-',''))),
                registry_directory=str(registry),tally_evidence=str(c['evidence']),publisher_evidence=str(c['mirror']),
                python=str(python),python_digest=transition.digest(python.read_bytes()),node=str(closure.root/'node'),node_digest=transition.digest((closure.root/'node').read_bytes()),
                signer=str(closure.root/'signer'),signer_digest=transition.digest((closure.root/'signer').read_bytes()))
        with self.diagnostics.operation(phase,'runtime_contract'):
            runtime_path=review/'evote-local-runtime.json'; runtime_path.write_bytes(canonical(runtime)); runtime_path.chmod(0o600)
        with self.diagnostics.operation(phase,'custody'):
            payload=json.loads(json.dumps(c['payload'])); payload['setup']=dict(c['custody_setup'])
        with self.diagnostics.operation(phase,'custody'):
            for role in ('ra_migrator_login','voting_migrator_login','ra_service_login'):
                payload['setup'][role]=c['passwords'][role].get_secret_value()
        with self.diagnostics.operation(phase,'custody'):
            password=SecretStr(secrets.token_urlsafe(48))
        with self.diagnostics.operation(phase,'custody'):
            vault=Path(runtime['custody_directory']); vault.mkdir(mode=0o700)
        with self.diagnostics.operation(phase,'custody'):
            cipher=seal(old_plan,payload,password); (vault/'custody.enc').write_bytes(cipher); (vault/'custody.enc').chmod(0o600)
        with self.diagnostics.operation(phase,'registry'):
            public=Custody.public_inventory(payload); ids=key_ids(plan)
        with self.diagnostics.operation(phase,'registry'):
            for name,value in {'public-key-fingerprints.json':public,'public-trust.json':dict(authority=public['manifest_signing']['pin'],
                evidence=public['evidence_signing']['pin'],evidence_key_id=ids['evidence'],publication=public['publication_signing']['pin'],publication_key_id=ids['publication'])}.items():
                p=registry/name; p.write_bytes(canonical(value)); p.chmod(0o600)
        with self.diagnostics.operation(phase,'generations'):
            manager=transition.Generations(store,registry)
        boot=[runtime['approval']['boot_id']]
        def guest(release,py,p,r): require(json.loads(Path(r).read_bytes())['approval']['boot_id']==boot[0],'IDENTITY')
        def observe(release,py,p,r):
            result=dict(json.loads(Path(r).read_bytes())['approval']); result['boot_id']=boot[0]; return result
        try:
            # Only the live-VM collector is synthetic. No source/quiescence/SQL/
            # resource/crypto/authorization/ownership check is bypassed.
            with self.diagnostics.operation(phase,'generations'), patch.object(transition,'guest_check',guest),patch.object(transition,'observe_boot',observe),manager.locked():
                def approval(action,**args):
                    with self.diagnostics.operation(phase,'authorization_description'):
                        request=manager.describe(action,python,**args)
                    with self.diagnostics.operation(phase,'authorization_construction'):
                        return action+' '+transition.digest(canonical(request))
                confirmation=approval('ENROLL',release=old,plan_path=old_path,runtime_path=runtime_path)
                with self.diagnostics.operation(phase,'enrollment'):
                    try:
                        enrolled=manager.enroll(old,old_path,runtime_path,python,password,confirmation)
                    except transition.ReviewRefused as error:
                        _uid_refusal_evidence(error,runtime,origin_anchors)
                        raise
                with self.diagnostics.operation(phase,'preparation'):
                    prepared=manager.prepare(new,python,password,approval('PREPARE',release=new))
                with self.diagnostics.operation(phase,'activation'):
                    manager.switch(prepared,python,password,approval('ACTIVATE',name=prepared))
                boot[0]=str(uuid4())
                with self.diagnostics.operation(phase,'boot_reapproval'):
                    request=manager.boot_request(python,host_review=runtime['approval']['host_review'])
                with self.diagnostics.operation(phase,'boot_reapproval'):
                    manager.reapprove_boot(python,request,'REAPPROVE_BOOT '+transition.digest(canonical(request)))
                with self.diagnostics.operation(phase,'rollback_target'):
                    request=manager.boot_request(python,target=enrolled,host_review=runtime['approval']['host_review'])
                with self.diagnostics.operation(phase,'rollback_target'):
                    target=manager.reapprove_boot(python,request,'REAPPROVE_BOOT '+transition.digest(canonical(request)))
                with self.diagnostics.operation(phase,'rollback'):
                    manager.switch(target,python,password,approval('ROLLBACK',name=target),rollback=True)
                with self.diagnostics.operation(phase,'restored_custody'):
                    selected=manager.path(manager.active()[0]); restored=unseal(old_plan,transition.private_read(selected/vault.name/'custody.enc'),password)
                with self.diagnostics.operation(phase,'restored_custody'):
                    require(canonical(restored)==canonical(payload) and key_ids(old_plan)==key_ids(plan),'IDENTITY')
        finally: self.diagnostics.call(phase,'manager_cleanup',manager.close)
        with self.diagnostics.operation(phase,'relay_restart'):
            for kind in ('ra','voting'): transport.start_one(kind)
        with self.diagnostics.operation(phase,'sql_resource_compare'):
            for kind in ('ra','voting'):
                require(snapshot(c['setup'],kind)==before[kind] and canonical(vars(transport._collect(kind)))==endpoints[kind],'IDENTITY')
        with self.diagnostics.operation(phase,'evidence_compare'):
            after={str(p):p.read_bytes() for directory in (c['evidence'],c['mirror']) for p in directory.iterdir()}
        with self.diagnostics.operation(phase,'evidence_compare'):
            require(after==artifacts,'IDENTITY')
        with self.diagnostics.operation(phase,'credentials'):
            for service,spec in SERVICES.items():
                with self.diagnostics.operation(phase,'custody'):
                    for role in spec['roles']:
                        kind=ROLE_DATABASE[role]
                        factory=connection_factory(plan,service,role,SecretStr(restored['passwords'][role]),boundary=lambda kind=kind:transport.verify(kind))
                        with factory(): pass
        with self.diagnostics.operation(phase,'application_reinitialize'):
            apps.__init__(plan,transport,closure,c['directory']/('restarted-'+phase+'.jsonl'),listen_ports=ports,continuation=receipt)
        with self.diagnostics.operation(phase,'slot_restart'):
            for slot,config in launches.items(): apps.start(slot,config)
        self.phases.append(phase)
        print('PASS guarded_release checkpoint=continuity_'+phase,flush=True)


def main():
    from scripts.local_demo_preflight import PublicArgumentParser
    parser=PublicArgumentParser(); parser.add_argument('--node',required=True,type=Path); parser.add_argument('--signer',required=True,type=Path)
    parser.add_argument('--linux-tests-only',action='store_true')
    state=['preflight']; resource=['preflight']; continuity=None
    try:
        args=parser.parse_args(); gate.authorize()
        if args.linux_tests_only:
            linux_tests(args.node,args.signer); return 0
        continuity=Continuity()
        gate.guarded.run(args.node,args.signer,resource,election_journey=lambda **context:
            gate.election(args.node,args.signer,state,maintenance=continuity,validation_assets=assets(args.node),**context))
        require(continuity.phases==['OPEN','CLOSED','TALLIED','PUBLISHED'] and continuity.native_complete,'LIFECYCLE')
        print('PASS guarded_release checkpoint=complete',flush=True); return 0
    except BaseException as error:
        if continuity is not None: continuity.diagnostics.report(error)
        print('FAIL guarded_release checkpoint='+('election' if state[0]!='preflight' else 'preflight'),flush=True); return 1


if __name__=='__main__': raise SystemExit(main())
