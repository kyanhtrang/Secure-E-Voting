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


class Continuity:
    def __init__(self): self.phases=[]; self.diagnostics=gate.MaintenanceDiagnostics()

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
        require(continuity.phases==['OPEN','CLOSED','TALLIED','PUBLISHED'],'LIFECYCLE')
        print('PASS guarded_release checkpoint=complete',flush=True); return 0
    except BaseException as error:
        if continuity is not None: continuity.diagnostics.report(error)
        print('FAIL guarded_release checkpoint='+('election' if state[0]!='preflight' else 'preflight'),flush=True); return 1


if __name__=='__main__': raise SystemExit(main())
