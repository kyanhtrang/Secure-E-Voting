"""Exact-path release correction. Path permission is NOT content approval."""
from copy import deepcopy
from pathlib import Path
import io
import subprocess
import tarfile
import os
import sys

import pytest
from deployment import local_runtime_transition as t
from deployment.local_demo_policy import ReviewRefused,ROOT

ADDITIONAL={'.github/workflows/guarded-full-election-e2e.yml',
    'scripts/guarded_full_election_e2e.py','scripts/guarded_election_services.py',
    'scripts/guarded_release_integration.py','tests/test_release_compatibility.py',
    '.github/workflows/guarded-local-runtime.yml','scripts/guarded_local_runtime_ci.py'}
REVIEWED=t.SOURCE_CHANGES-ADDITIONAL


@pytest.fixture(scope='module')
def manifests():
    historical=os.environ.get('EVOTE_TRANSITION_OLD_SOURCE')
    if historical:
        files=t.identity(Path(historical),'489af915698a0a2bd82c29ce836cd6f76ef383c6')['files']
    else:
        raw=subprocess.run(['git','archive','489af915698a0a2bd82c29ce836cd6f76ef383c6'],cwd=ROOT,capture_output=True,check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            files={member.name:t.digest(archive.extractfile(member).read()) for member in archive if member.isfile()}
    old={'files':files}
    def candidate(paths):
        result=deepcopy(old)
        for name in paths: result['files'][name]=t.digest((ROOT/name).read_bytes())
        return result
    final=candidate(t.SOURCE_CHANGES)
    if historical:
        actual=t.identity(Path(os.environ['EVOTE_TRANSITION_NEW_SOURCE']),'a'*40)
        assert actual['files']==final['files']
    return old,candidate(REVIEWED),final


def test_actual_historical_to_reviewed_and_final_inventory(manifests):
    assert len(REVIEWED)==13 and len(ADDITIONAL)==7
    old,reviewed,final=manifests
    t.release_changes(old,reviewed); t.release_changes(old,final)
    assert all(not any(character in path for character in '*?\\') and '..' not in Path(path).parts for path in t.SOURCE_CHANGES)


def test_original_in_memory_blocker_then_exact_correction(manifests,monkeypatch):
    old,_,final=manifests
    with monkeypatch.context() as scope:
        scope.setattr(t,'SOURCE_CHANGES',REVIEWED)
        with pytest.raises(ReviewRefused): t.release_changes(old,final)
    t.release_changes(old,final)


@pytest.mark.parametrize('name',['.github/workflows/unrelated.yml','tests/unrelated.py',
    'backend/admin/service.py','./scripts/guarded_release_integration.py',
    'scripts/../scripts/guarded_release_integration.py',
    'scripts//guarded_release_integration.py','scripts\\guarded_release_integration.py'])
def test_unapproved_and_noncanonical_changes_rejected(manifests,name):
    old,_,final=manifests; changed=deepcopy(final); changed['files'][name]='0'*64
    with pytest.raises(ReviewRefused): t.release_changes(old,changed)


@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0
    or not os.environ.get('EVOTE_TRANSITION_NEW_SOURCE'),reason='Explicit clean Linux export required')
@pytest.mark.parametrize('name',['scripts/guarded_release_integration.py','scripts/guarded_local_runtime_ci.py'])
def test_permitted_path_does_not_approve_unreviewed_content(name):
    root=Path(os.environ['EVOTE_TRANSITION_NEW_SOURCE'])
    release=t.identity(root,'a'*40)
    forged=deepcopy(release); forged['files'][name]='0'*64
    # Reject before any selected-release code runs, despite allowed path.
    with pytest.raises(ReviewRefused): t.probe(forged,Path(sys.executable),'build',identifiers={})


def test_previous_18_and_checkout_contract(manifests):
    old,_,final=manifests
    previous=deepcopy(final)
    name='.github/workflows/guarded-local-runtime.yml'
    previous['files'][name]=old['files'][name]
    previous['files']['scripts/guarded_local_runtime_ci.py']=old['files']['scripts/guarded_local_runtime_ci.py']
    t.release_changes(old,previous)
    assert len(t.SOURCE_CHANGES)==20
    import yaml
    workflow=yaml.safe_load((ROOT/name).read_text())
    checkout=workflow['jobs']['guarded-local-runtime']['steps'][0]
    assert checkout['with']['fetch-depth']==0
    assert checkout['with']['persist-credentials'] is False
    subprocess.run(['git','cat-file','-e','489af915698a0a2bd82c29ce836cd6f76ef383c6^{commit}'],cwd=ROOT,check=True) if not os.environ.get('EVOTE_TRANSITION_OLD_SOURCE') else None


@pytest.mark.parametrize('operation',sorted(__import__('scripts.guarded_full_election_e2e',fromlist=['DIAGNOSTIC_OPERATIONS']).DIAGNOSTIC_OPERATIONS))
def test_diagnostic_failures_and_secret_suppression(operation,capsys):
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    d=MaintenanceDiagnostics()
    class Unknown(Exception): pass
    with pytest.raises(Unknown):
        d.call('OPEN',operation,lambda:(_ for _ in ()).throw(Unknown('SECRET_CANARY')))
    with pytest.raises(RuntimeError):
        d.call('OPEN','manager_cleanup',lambda:(_ for _ in ()).throw(RuntimeError('SECRET_CANARY')))
    d.report(RuntimeError('SECRET_CANARY'))
    output=capsys.readouterr().out
    assert 'SECRET_CANARY' not in output and 'PASS ' not in output
    assert 'operation='+operation+' exception_kind=other' in output
    assert d.first==('OPEN',operation,'other')


def test_diagnostic_success_order_and_labels(capsys):
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    d=MaintenanceDiagnostics(); events=[]
    d.call('OPEN','browser_shutdown',lambda:events.append('browser'))
    d.call('OPEN','frontend_shutdown',lambda:events.append('frontend'))
    assert events==['browser','frontend'] and d.first is None
    out=capsys.readouterr().out
    assert out.index('browser_shutdown')<out.index('frontend_shutdown')
    with pytest.raises(ReviewRefused):d.call('SECRET_CANARY','untrusted',lambda:None)
    assert 'SECRET_CANARY' not in capsys.readouterr().out


def test_diagnostic_failure_exit_before_continuity(capsys):
    import ast
    from types import SimpleNamespace
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    source=ast.parse((ROOT/'scripts/guarded_release_integration.py').read_text())
    main=next(n for n in source.body if isinstance(n,ast.FunctionDef) and n.name=='main')
    class Parser:
        def add_argument(self,*a,**k): pass
        def parse_args(self): return SimpleNamespace(node=Path('/node'),signer=Path('/signer'),linux_tests_only=False)
    from scripts import local_demo_preflight
    original=local_demo_preflight.PublicArgumentParser
    local_demo_preflight.PublicArgumentParser=Parser
    diagnostic=MaintenanceDiagnostics()
    def fail(*a,**k):
        diagnostic.call('OPEN','browser_shutdown',lambda:(_ for _ in ()).throw(ValueError('SECRET_CANARY')))
    gate=SimpleNamespace(authorize=lambda:None,guarded=SimpleNamespace(run=fail))
    namespace=dict(gate=gate,Path=Path,Continuity=lambda:SimpleNamespace(diagnostics=diagnostic))
    try:
        exec(compile(ast.Module(body=[main],type_ignores=[]),'isolated-main','exec'),namespace)
        assert namespace['main']()==1
    finally: local_demo_preflight.PublicArgumentParser=original
    out=capsys.readouterr().out
    assert 'operation=browser_shutdown' in out and 'FAIL guarded_release' in out
    assert 'SECRET_CANARY' not in out and 'continuity_OPEN' not in out


def test_nested_cleanup_preserves_first_failure(capsys):
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    d=MaintenanceDiagnostics()
    with pytest.raises(RuntimeError) as caught:
        try:
            d.call('OPEN','frontend_shutdown',lambda:(_ for _ in ()).throw(ValueError('SECRET_CANARY')))
        finally:
            d.call('OPEN','manager_cleanup',lambda:(_ for _ in ()).throw(RuntimeError('SECRET_CANARY')))
    d.report(caught.value)
    out=capsys.readouterr().out
    assert 'FAIL guarded_maintenance phase=OPEN operation=frontend_shutdown exception_kind=value_error' in out
    assert 'relation=secondary phase=OPEN operation=manager_cleanup' in out
    assert 'SECRET_CANARY' not in out


@pytest.fixture
def actual_credential_loop():
    """Execute the actual harness AST subtree, not a rewritten intended loop.

    Extraction avoids importing Linux-only pwd or running SQL/containers.
    Statement bodies and diagnostic wrappers are compiled without rewriting.
    """
    import ast
    from contextlib import contextmanager
    from types import SimpleNamespace
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    source=ast.parse((ROOT/'scripts/guarded_release_integration.py').read_text())
    method=next(n for n in ast.walk(source) if isinstance(n,ast.FunctionDef) and n.name=='__call__')
    loop=next(n for n in method.body if isinstance(n,ast.With) and any(
        isinstance(item.context_expr,ast.Call) and any(isinstance(a,ast.Constant) and a.value=='credentials' for a in item.context_expr.args)
        for item in n.items))
    code=compile(ast.Module(body=[loop],type_ignores=[]),'actual-harness-credential-loop','exec')
    def run(services,fail=None):
        events=[]; diagnostic=MaintenanceDiagnostics()
        roles={role:'synthetic_db' for spec in services.values() for role in spec['roles']}
        passwords={role:'synthetic-'+role for role in roles}
        def factory(plan,service,role,password,*,boundary):
            events.append(('factory',service,role,password))
            @contextmanager
            def connect():
                events.append(('enter',service,role))
                if role==fail: raise ValueError('SECRET_CANARY')
                try: yield
                finally: events.append(('exit',service,role))
            return connect
        scope=dict(self=SimpleNamespace(diagnostics=diagnostic),phase='OPEN',SERVICES=services,
            ROLE_DATABASE=roles,restored={'passwords':passwords},plan={},SecretStr=lambda value:value,
            transport=SimpleNamespace(verify=lambda _:None),connection_factory=factory)
        try: exec(code,scope)
        except BaseException as error: return events,diagnostic,error
        return events,diagnostic,None
    return run


def test_actual_credential_loop_all_roles_once(actual_credential_loop):
    services={'empty_first':{'roles':[]},'multi':{'roles':['first','second']},
        'empty_middle':{'roles':[]},'single':{'roles':['third']},'empty_last':{'roles':[]}}
    events,diagnostic,error=actual_credential_loop(services)
    assert error is None
    pairs=[('multi','first'),('multi','second'),('single','third')]
    expected=[]
    for service,role in pairs:
        expected.extend([('factory',service,role,'synthetic-'+role),('enter',service,role),('exit',service,role)])
    assert events==expected and diagnostic.first is None


def test_actual_credential_loop_empty_services(actual_credential_loop):
    events,diagnostic,error=actual_credential_loop({'empty_a':{'roles':[]},'empty_b':{'roles':[]}})
    assert error is None and events==[] and diagnostic.first is None


def test_actual_credential_loop_nonfinal_failure(actual_credential_loop,capsys):
    events,diagnostic,error=actual_credential_loop({'multi':{'roles':['first','second']},'single':{'roles':['third']}},fail='first')
    assert type(error) is ValueError
    assert events==[('factory','multi','first','synthetic-first'),('enter','multi','first')]
    diagnostic.report(error)
    out=capsys.readouterr().out
    assert diagnostic.first==('OPEN','custody','value_error')
    assert 'operation=custody exception_kind=value_error' in out
    assert 'relation=secondary phase=OPEN operation=credentials' in out
    assert 'SECRET_CANARY' not in out and 'PASS guarded_maintenance' not in out


@pytest.mark.parametrize('start,stop,step,failed,prepared,valid',[
 ('INITIAL','OPEN',2,False,False,True),('OPEN','COMPLETE',4,False,False,True),
 ('COMPLETE','COMPLETE',4,False,False,True),('INITIAL','OPEN',1,False,False,False),
 ('INITIAL','OPEN',3,False,False,False),('INITIAL','OPEN',2,True,False,False),
 ('INITIAL','OPEN',2,False,True,False),('OPEN','COMPLETE',2,False,False,False),
 ('OPEN','COMPLETE',3,False,False,False)])
def test_transition_checkpoint_strict(start,stop,step,failed,prepared,valid):
    from scripts.guarded_election_services import InterruptedPublisher
    value=object.__new__(InterruptedPublisher);value.checkpoint=(start,stop)
    value.step,value.failed,value.prepared=step,failed,prepared
    if valid:value.verify_checkpoint()
    else:
        with pytest.raises(ReviewRefused):value.verify_checkpoint()
    if step!=4 or failed or prepared:
        with pytest.raises(ReviewRefused):value.verify_complete()
    else:value.verify_complete()


def test_actual_transition_restart_wiring(monkeypatch):
    import io
    from scripts import guarded_election_services as services
    from types import SimpleNamespace
    monkeypatch.setattr(services,'authorize',lambda:None)
    config={'plan':{'profile':'synthetic'},'election_bundle':{'manifest':'synthetic'}}
    binding=services.transition_binding(config)
    config['transition_checkpoint']={'start':'INITIAL','stop':'OPEN','binding':binding}
    # Real Applications.close issues the receipt only after the all-child
    # shutdown success boundary. No SQL/real process coverage is claimed here.
    app=object.__new__(services.Applications)
    def stopped(config):
        app.closed=False;app.children={};app.responses={};app.close_failure=None
        app.registry=io.StringIO();app.launches={'admin_transitions':config};app.close()
        return app.transition_receipt
    services.transition_start(config)
    receipt=stopped(config)
    for phase in ('OPEN','CLOSED','TALLIED','PUBLISHED'):
        launches=services.transition_resume({'admin_transitions':config},receipt,phase)
        config=launches['admin_transitions'];services.transition_start(config,receipt)
        assert config['transition_checkpoint']['start']==('OPEN' if phase=='OPEN' else 'COMPLETE')
        assert config['transition_checkpoint']['stop']=='COMPLETE'
        receipt=stopped(config)
    for bad in (None,object()):
        with pytest.raises(ReviewRefused):services.transition_resume({'admin_transitions':config},bad,'PUBLISHED')
        with pytest.raises(ReviewRefused):services.transition_start(config,bad)
    with pytest.raises(ReviewRefused):services.transition_resume({'admin_transitions':config},receipt,'OPEN')
    changed=dict(config,plan={'profile':'different'})
    with pytest.raises(ReviewRefused):services.transition_start(changed,receipt)
    with pytest.raises(ReviewRefused):services.TransitionContinuation(object(),binding,'OPEN')


@pytest.mark.parametrize('value',[{'start':'INITIAL','stop':'COMPLETE','binding':'bad'},
 {'start':2,'stop':'OPEN','binding':'bad'}, {'start':'UNKNOWN','stop':'OPEN','binding':'bad'},
 {'start':'INITIAL','stop':'OPEN','binding':'bad','counter':2}])
def test_transition_contract_unknown_claims_refused(value):
    from scripts.guarded_election_services import transition_contract
    with pytest.raises(ReviewRefused):transition_contract({'plan':{},'election_bundle':{},'transition_checkpoint':value})


@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0 or not os.environ.get('EVOTE_TRANSITION_NEW_SOURCE'),reason='Explicit isolated Linux worker fixture')
@pytest.mark.parametrize('start,step,failed,prepared,expected',[
 ('default',2,False,False,2),('default',4,False,False,0),
 ('INITIAL',2,False,False,0),('OPEN',4,False,False,0),('COMPLETE',4,False,False,0),
 ('INITIAL',1,False,False,2),('INITIAL',2,True,False,2),('INITIAL',2,False,True,2)])
def test_real_checkpoint_worker_shutdown(start,step,failed,prepared,expected):
    import socket,signal,json,base64
    from uuid import uuid4
    from scripts import guarded_election_services as services
    from deployment.local_runtime_processes import observe
    child=r'''
import sys
root,control,listener,step,failed,prepared=sys.argv[1:];sys.path.insert(0,root)
from scripts import guarded_election_services as s
from backend.admin import auth,router,service,store
from backend.crypto import credential_protocol as cp
from deployment import local_runtime_apps as apps,local_runtime_database as db
from contextlib import contextmanager
from fastapi import FastAPI
@contextmanager
def connect():yield None
db.connection_factory=lambda *a,**k:connect
store.VotingAdminStore=lambda *a:None
store.RAPublisherStore=lambda *a:None
auth.AdminAuthentication=lambda *a:None
service.AdminService=lambda *a:None
service.ManifestAuthority=lambda *a:None
router.create_admin_app=lambda *a:FastAPI()
apps.private_key=lambda *a:None
apps.public_keyset=lambda *a:None
cp.verify_manifest=lambda *a:(None,'0'*64)
s.launch_configuration=lambda *a:'admin'
s.validate_configuration=lambda *a:None
original=s.InterruptedPublisher
def publisher(*a,**k):
    value=original(*a,**k);value.step=int(step);value.failed=failed=='1';value.prepared=prepared=='1';return value
s.InterruptedPublisher=publisher
sys.argv=['fixture','unused',root,'admin_transitions',control,listener]
s.worker()
'''
    enc=lambda n:base64.urlsafe_b64encode(bytes(n)).decode().rstrip('=')
    config={'election_bundle':{'manifest':{'election_id':str(uuid4())}},'plan':{'identifiers':{'admin':str(uuid4())}},'package':{'passwords':{'voting_admin_login':'synthetic','ra_election_publisher_login':'synthetic'},'verifiers':{'admin':{'username':'synthetic','salt':enc(16),'digest':enc(32)}},'public':{'manifest_signing':{'pin':enc(32)}}}}
    if start!='default':config['transition_checkpoint']=dict(start=start,stop='OPEN' if start=='INITIAL' else 'COMPLETE',binding=services.transition_binding(config))
    parent,channel=socket.socketpair();listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
    process=subprocess.Popen([sys.executable,'-B','-c',child,str(ROOT),str(channel.fileno()),str(listener.fileno()),str(step),str(int(failed)),str(int(prepared))],user=61091,group=61091,extra_groups=[],pass_fds=(channel.fileno(),listener.fileno()),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},cwd=ROOT)
    pidfd=os.pidfd_open(process.pid);transcript=services.Transcript(process.stdout)
    try:
        process.stdin.write(json.dumps(config).encode()+b'\n');process.stdin.flush()
        assert transcript.get(timeout=20)==b'READY\n'
        ref=observe(str(uuid4()),'admin',process.pid)
        if expected:
            with pytest.raises(ReviewRefused) as error:services.shutdown(process,pidfd,ref,transcript)
            assert error.value.teardown_operation=='process_exit'
        else:services.shutdown(process,pidfd,ref,transcript)
        assert process.returncode==expected
    finally:
        if process.poll() is None:signal.pidfd_send_signal(pidfd,signal.SIGTERM);process.wait(timeout=10)
        transcript.reader.join(timeout=2);os.close(pidfd);process.stdin.close();process.stdout.close();parent.close();channel.close();listener.close()



def test_real_publisher_sequence_continues_without_replay():
    from contextlib import contextmanager
    from types import SimpleNamespace
    from uuid import uuid4
    import hashlib
    from psycopg import pq,Transaction
    from scripts.guarded_election_services import InterruptedPublisher
    from backend.admin.store import AdminError
    election,actor=uuid4(),uuid4();raw=b'synthetic';digest=hashlib.sha256(raw).digest();events=[]
    class Connection:
        closed=broken=False
        info=SimpleNamespace(status=pq.ConnStatus.OK,transaction_status=pq.TransactionStatus.IDLE)
        @contextmanager
        def transaction(self,*,force_rollback):
            assert force_rollback is True
            tx=SimpleNamespace(connection=self,savepoint_name='',status=Transaction.Status.ACTIVE)
            yield tx
            tx.status=Transaction.Status.ROLLED_BACK_EXPLICITLY;events.append('rollback')
        def execute(self,query,args):
            assert args[0]==election and args[-1]==actor
            reply=dict(config_hash=digest.hex())
            if 'ra_admin.prepare(' in query:events.append('prepare')
            else:
                assert 'ra_admin.reconcile(' in query
                events.append(('reconcile',args[2]));reply.update(enabled=not args[2],closed=args[2])
            return SimpleNamespace(fetchone=lambda:(reply,))
    @contextmanager
    def connect():yield Connection()
    for start,stop,closed in [('INITIAL','OPEN',False),('OPEN','COMPLETE',True)]:
        pub=InterruptedPublisher(connect,election,digest,actor,checkpoint=(start,stop))
        for attempt in range(2):
            pub.prepare(election,raw,None,None,None,actor)
            if attempt==0:
                with pytest.raises(AdminError):pub.reconcile(election,digest,closed,actor)
                with pytest.raises(ReviewRefused):pub.verify_checkpoint()
            else:pub.reconcile(election,digest,closed,actor)
        pub.verify_checkpoint()
    assert events.count(('reconcile',False))==events.count(('reconcile',True))==2
    assert events.count('rollback')==2
    before=list(events)
    for phase in ('CLOSED','TALLIED','PUBLISHED','FINAL'):
        pub=InterruptedPublisher(connect,election,digest,actor,checkpoint=('COMPLETE','COMPLETE'))
        pub.verify_checkpoint();pub.verify_complete()
        with pytest.raises(ReviewRefused):pub.prepare(election,raw,None,None,None,actor)
    assert events==before


@pytest.fixture
def actual_launch_lab(monkeypatch):
    if sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0 or not os.environ.get('EVOTE_TRANSITION_NEW_SOURCE'):
        pytest.skip('Explicit isolated Linux actual-launch fixture')
    import ast,json,socket,tempfile,base64
    from types import SimpleNamespace
    from uuid import uuid4
    from scripts import guarded_election_services as s
    source=ast.parse(Path(__file__).read_text())
    node=next(n for n in source.body if isinstance(n,ast.FunctionDef) and n.name=='test_real_checkpoint_worker_shutdown')
    child=ast.literal_eval(next(n.value for n in node.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='child' for t in n.targets)))
    real_popen=s.subprocess.Popen
    lab=SimpleNamespace(calls=[],failure=None,block=None,release=None)
    def popen(command,**kwargs):
        lab.calls.append('popen')
        if lab.failure=='popen':raise OSError('SECRET_CANARY')
        if lab.block is not None:
            lab.block.set();assert lab.release.wait(10)
        kwargs['cwd']=ROOT
        # Only application/bootstrap dependencies are synthetic. Actual start,
        # worker, Uvicorn, sockets, pidfd, Transcript and close are unchanged.
        return real_popen([sys.executable,'-B','-c',child,str(ROOT),command[-2],command[-1],str(lab.step),'0','0'],**kwargs)
    monkeypatch.setattr(s.subprocess,'Popen',popen)
    monkeypatch.setattr(s,'authorize',lambda:None)
    monkeypatch.setattr(s,'launch_configuration',lambda slot,config:'admin')
    enc=lambda n:base64.urlsafe_b64encode(bytes(n)).decode().rstrip('=')
    config={'service':'admin','election_bundle':{'manifest':{'election_id':str(uuid4())}},'plan':{'identifiers':{'admin':str(uuid4()),'profile':str(uuid4())}},'package':{'passwords':{'voting_admin_login':'synthetic','ra_election_publisher_login':'synthetic'},'verifiers':{'admin':{'username':'synthetic','salt':enc(16),'digest':enc(32)}},'public':{'manifest_signing':{'pin':enc(32)}}}}
    config['transition_checkpoint']=dict(start='INITIAL',stop='OPEN',binding=s.transition_binding(config))
    apps=[]
    def controller(receipt=None):
        app=object.__new__(s.Applications)
        app.plan=config['plan'];app.closed=False;app.close_failure=None;app.children={};app.responses={};app.ready_slots=set();app.launches={};app.listen_ports={};app.transition_receipt=None;app.continuation=receipt
        app.closure=SimpleNamespace(verify=lambda:None,root=ROOT.parent)
        app.containers=SimpleNamespace(verify=lambda kind:None)
        app.accounts={'admin':(61091,61091)};app.registry=tempfile.TemporaryFile(mode='w+')
        apps.append(app);return app
    def initial():
        app=controller();lab.step=2;app.start('admin_transitions',config);app.close()
        assert app.transition_receipt is not None
        return app.transition_receipt
    lab.controller=controller;lab.initial=initial;lab.config=config;lab.services=s
    try:yield lab
    finally:
        lab.block=None
        if lab.release is not None:lab.release.set()
        for app in reversed(apps):app.close()


def test_actual_start_single_use_and_fresh_receipt(actual_launch_lab):
    lab=actual_launch_lab;s=lab.services;receipt=lab.initial()
    resumed=s.transition_resume({'admin_transitions':lab.config},receipt,'OPEN')['admin_transitions']
    s.transition_start(resumed,receipt);s.transition_start(resumed,receipt)
    app=lab.controller(receipt);lab.step=4;app.start('admin_transitions',resumed)
    count=len(lab.calls)
    with pytest.raises(ReviewRefused):lab.controller(receipt).start('admin_transitions',resumed)
    assert len(lab.calls)==count
    app.close();fresh=app.transition_receipt;assert fresh is not None and fresh is not receipt
    with pytest.raises(ReviewRefused):s.transition_start(resumed,receipt)
    completed=s.transition_resume({'admin_transitions':resumed},fresh,'CLOSED')['admin_transitions']
    next_app=lab.controller(fresh);next_app.start('admin_transitions',completed);next_app.close()


@pytest.mark.parametrize('failure',['popen','readiness'])
def test_actual_start_failure_retires_receipt(actual_launch_lab,monkeypatch,failure):
    lab=actual_launch_lab;s=lab.services;receipt=lab.initial()
    resumed=s.transition_resume({'admin_transitions':lab.config},receipt,'OPEN')['admin_transitions']
    app=lab.controller(receipt);lab.step=4
    primary=TimeoutError('SECRET_CANARY') if failure=='readiness' else None
    if failure=='popen':lab.failure='popen'
    else:
        original=s.Transcript.get;first=[True]
        def get(self,**kwargs):
            if first[0]:
                first[0]=False;original(self,**kwargs);raise primary
            return original(self,**kwargs)
        monkeypatch.setattr(s.Transcript,'get',get)
    with pytest.raises((OSError,TimeoutError)) as caught:app.start('admin_transitions',resumed)
    if primary is not None:assert caught.value is primary
    count=len(lab.calls)
    with pytest.raises(ReviewRefused):lab.controller(receipt).start('admin_transitions',resumed)
    assert len(lab.calls)==count
    lab.failure=None;app.close();assert app.transition_receipt is None


def test_actual_start_overlapping_receipt_use(actual_launch_lab):
    import threading
    lab=actual_launch_lab;s=lab.services;receipt=lab.initial()
    resumed=s.transition_resume({'admin_transitions':lab.config},receipt,'OPEN')['admin_transitions']
    lab.step=4;lab.block=threading.Event();lab.release=threading.Event();app=lab.controller(receipt);errors=[]
    def launch():
        try:app.start('admin_transitions',resumed)
        except BaseException as error:errors.append(error)
    thread=threading.Thread(target=launch);thread.start()
    try:
        assert lab.block.wait(10);count=len(lab.calls)
        with pytest.raises(ReviewRefused):lab.controller(receipt).start('admin_transitions',resumed)
        assert len(lab.calls)==count
    finally:lab.release.set();thread.join(30);lab.block=None
    assert not thread.is_alive() and not errors
    app.close()


@pytest.mark.parametrize('mismatch',['plan','bundle','checkpoint','initial_claim'])
def test_actual_start_invalid_receipt_admission(actual_launch_lab,mismatch):
    from copy import deepcopy
    lab=actual_launch_lab;s=lab.services;receipt=lab.initial()
    resumed=s.transition_resume({'admin_transitions':lab.config},receipt,'OPEN')['admin_transitions']
    invalid=deepcopy(resumed)
    if mismatch=='plan':invalid['plan']['identifiers']['profile']='different'
    elif mismatch=='bundle':invalid['election_bundle']['manifest']['election_id']='different'
    elif mismatch=='checkpoint':invalid['transition_checkpoint']['start']='COMPLETE'
    else:invalid=deepcopy(lab.config)
    if mismatch in {'plan','bundle'}:invalid['transition_checkpoint']['binding']=s.transition_binding(invalid)
    count=len(lab.calls)
    with pytest.raises(ReviewRefused):lab.controller(receipt).start('admin_transitions',invalid)
    assert len(lab.calls)==count
    s.transition_start(resumed,receipt)  # Invalid admission did not spend it.


@pytest.mark.parametrize('code',sorted(__import__('deployment.local_demo_policy',fromlist=['CODES']).CODES)+['SECRET_CANARY',None,[],{}])
def test_refusal_metadata_allowlists(code,capsys):
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    from deployment.local_demo_policy import CODES
    error=ReviewRefused();error.code=code;error.transition_check=['SECRET_CANARY'];error.probe_check='SECRET_CANARY';error.probe_code={}
    d=MaintenanceDiagnostics()
    with pytest.raises(ReviewRefused):
        with d.operation('OPEN','enrollment'):raise error
    d.report(error);out=capsys.readouterr().out
    assert 'SECRET_CANARY' not in out and 'check=unknown' in out
    expected=code if type(code) is str and code in CODES else 'UNKNOWN'
    assert 'refusal_code='+expected in out


@pytest.mark.parametrize('check',sorted(t.REFUSAL_CHECKS))
def test_fixed_refusal_check_tags(check,capsys):
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    d=MaintenanceDiagnostics();error=ReviewRefused('IDENTITY')
    with pytest.raises(ReviewRefused) as caught:
        with d.operation('OPEN','enrollment'),t.diagnostic_check(check):raise error
    assert caught.value is error
    d.report(error);out=capsys.readouterr().out
    assert 'check='+check in out and 'refusal_code=IDENTITY' in out


def test_propagated_vs_independent_diagnostics(capsys):
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    d=MaintenanceDiagnostics();error=ReviewRefused('ROLE')
    with pytest.raises(ReviewRefused):
        with d.operation('OPEN','generations'):
            with d.operation('OPEN','enrollment'):raise error
    with pytest.raises(ValueError):d.call('OPEN','manager_cleanup',lambda:(_ for _ in ()).throw(ValueError('SECRET_CANARY')))
    d.report(ValueError('SECRET_CANARY'));out=capsys.readouterr().out
    assert 'attribution=propagated' in out and 'attribution=independent' in out
    assert 'FAIL guarded_maintenance phase=OPEN operation=enrollment' in out
    assert 'refusal_code=ROLE' in out and 'SECRET_CANARY' not in out


@pytest.mark.parametrize('failure',['description','construction','enrollment'])
def test_actual_enrollment_description_order(failure,tmp_path,capsys,monkeypatch,uid_helpers):
    import ast
    from types import SimpleNamespace
    from unittest.mock import Mock
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    source=ast.parse((ROOT/'scripts/guarded_release_integration.py').read_text())
    approval=next(n for n in ast.walk(source) if isinstance(n,ast.FunctionDef) and n.name=='approval')
    parent=next(n for n in ast.walk(source) if isinstance(n,ast.FunctionDef) and n.name=='__call__')
    confirmation=next(n for n in ast.walk(parent) if isinstance(n,ast.Assign) and any(isinstance(v,ast.Name) and v.id=='confirmation' for v in n.targets))
    call=next(n for n in ast.walk(parent) if isinstance(n,ast.With) and any(isinstance(i.context_expr,ast.Call) and any(isinstance(a,ast.Constant) and a.value=='enrollment' for a in i.context_expr.args) for i in n.items))
    manager=object.__new__(t.Generations);manager.root=tmp_path;manager.registry=tmp_path/'registry';(tmp_path/'nonempty').write_text('synthetic')
    manager.describe=Mock(return_value={})
    if failure=='description':manager.describe.side_effect=ReviewRefused('SOURCE')
    canonical_fn=__import__('deployment.local_demo_policy',fromlist=['canonical']).canonical
    if failure=='construction':canonical_fn=Mock(side_effect=ValueError('SECRET_CANARY'))
    original=manager.enroll;manager.enroll=Mock(wraps=original)
    d=MaintenanceDiagnostics();scope=dict(self=SimpleNamespace(diagnostics=d),phase='OPEN',manager=manager,python=None,transition=t,canonical=canonical_fn,old=None,old_path=None,runtime_path=None,password=None,_uid_refusal_evidence=uid_helpers['_uid_refusal_evidence'],runtime={},origin_anchors=None)
    exec(compile(ast.Module(body=[approval],type_ignores=[]),'actual-approval','exec'),scope)
    with pytest.raises((ReviewRefused,ValueError)):
        exec(compile(ast.Module(body=[confirmation,call],type_ignores=[]),'actual-enrollment-call','exec'),scope)
    assert manager.enroll.call_count==(1 if failure=='enrollment' else 0)
    expected={'description':'authorization_description','construction':'authorization_construction','enrollment':'enrollment'}[failure]
    assert d.first[1]==expected
    if failure=='enrollment':assert d.first_error.transition_check=='enroll_guard_2'
    d.report(d.first_error);out=capsys.readouterr().out
    assert 'SECRET_CANARY' not in out
    if failure!='enrollment':assert 'operation=enrollment' not in out


@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0 or not os.environ.get('EVOTE_TRANSITION_NEW_SOURCE'),reason='Explicit isolated Linux live UID check')
def test_real_quiescence_uid_attribution():
    import signal
    runtime={'accounts':{'synthetic':[62099,62099]},'relay_accounts':{},'signer':'/unused'}
    child=subprocess.Popen([sys.executable,'-B','-c','import time;time.sleep(60)'],user=62099,group=62099,extra_groups=[],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    fd=os.pidfd_open(child.pid)
    try:
        with pytest.raises(ReviewRefused) as caught:t.quiescent(runtime)
        assert caught.value.code=='LIFECYCLE'
        assert caught.value.transition_check=='quiescence_live_service_uid'
    finally:
        # Only this exclusive synthetic child is stopped AFTER the refusal.
        signal.pidfd_send_signal(fd,signal.SIGTERM);child.wait(timeout=10);os.close(fd)
    t.quiescent(runtime)


from tests.test_local_runtime_transition import lab,releases
from tests.test_guarded_full_election import materials

@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0 or not os.environ.get('EVOTE_TRANSITION_OLD_SOURCE'),reason='Explicit clean source probe fixture')
def test_real_probe_executable_attribution(lab):
    import json
    from deployment.local_demo_policy import canonical
    runtime=json.loads(lab['runtime_path'].read_bytes());runtime['signer_digest']='0'*64
    lab['runtime_path'].write_bytes(canonical(runtime))
    with pytest.raises(ReviewRefused) as caught:t.probe(lab['old'],lab['python'],'contract',lab['plan_path'],lab['runtime_path'])
    info=t.refusal_details(caught.value)
    assert info['refusal_code']=='SOURCE' and info['probe_code']=='SOURCE'
    assert info['probe_check']=='executable_signer'


@pytest.mark.parametrize('stderr',[b'EVOTE_PROBE_DIAGNOSTIC {"check":"SECRET_CANARY","code":"SECRET_CANARY"}',b'SECRET_CANARY',b'EVOTE_PROBE_DIAGNOSTIC {"check":[],"code":{}}'])
def test_probe_diagnostic_frame_never_approves_or_leaks(monkeypatch,stderr,capsys):
    from types import SimpleNamespace
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    release={'root':'/synthetic','revision':'a'*40}
    monkeypatch.setattr(t,'identity',lambda *a:release)
    monkeypatch.setattr(t.subprocess,'run',lambda *a,**k:SimpleNamespace(returncode=1,stdout=b'',stderr=stderr))
    d=MaintenanceDiagnostics()
    with pytest.raises(ReviewRefused) as caught:
        with d.operation('OPEN','authorization_description'):t.probe(release,Path('/synthetic/python'),'validate')
    assert caught.value.code=='SOURCE'
    d.report(caught.value);out=capsys.readouterr().out
    assert 'SECRET_CANARY' not in out and 'probe_check=unknown' in out


@pytest.mark.parametrize('cause',['listener','runtime_command'])
@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0 or not os.environ.get('EVOTE_TRANSITION_NEW_SOURCE'),reason='Explicit isolated Linux guard attribution')
def test_other_quiescence_attribution(monkeypatch,cause):
    original=Path.read_text
    def text(path,*a,**k):
        if path==Path('/proc/net/tcp'):
            return 'header\n0: 0100007F:1F40 00000000:0000 0A\n' if cause=='listener' else 'header\n'
        if path==Path('/proc/net/tcp6'):return 'header\n'
        return original(path,*a,**k)
    monkeypatch.setattr(Path,'read_text',text)
    if cause=='runtime_command':monkeypatch.setattr(t,'runtime_command',lambda *a:True)
    with pytest.raises(ReviewRefused) as caught:t.quiescent({'accounts':{},'relay_accounts':{},'signer':'/unused'})
    assert caught.value.transition_check==('quiescence_listener' if cause=='listener' else 'quiescence_runtime_command')



def test_primary_and_independent_cleanup_teardown_details(capsys):
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    d=MaintenanceDiagnostics();primary=ReviewRefused('ROLE');cleanup=ReviewRefused('OWNERSHIP')
    primary.teardown_slot='admin';primary.teardown_operation='process_exit'
    cleanup.teardown_slot='controller';cleanup.teardown_operation='journal'
    with pytest.raises(ReviewRefused):
        with d.operation('OPEN','enrollment'):raise primary
    with pytest.raises(ReviewRefused):
        with d.operation('OPEN','manager_cleanup'):raise cleanup
    d.report(cleanup);out=capsys.readouterr().out
    assert 'teardown_slot=admin operation=process_exit' in out
    assert 'teardown_slot=controller operation=journal' in out
    assert 'refusal_code=ROLE' in out and 'refusal_code=OWNERSHIP' in out



def test_independent_cleanup_propagation_is_not_double_counted(capsys):
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    d=MaintenanceDiagnostics();primary=ReviewRefused('ROLE');cleanup=ReviewRefused('OWNERSHIP')
    with pytest.raises(ReviewRefused):
        with d.operation('OPEN','enrollment'):raise primary
    with pytest.raises(ReviewRefused):
        with d.operation('OPEN','generations'):
            with d.operation('OPEN','manager_cleanup'):raise cleanup
    d.report(cleanup);out=capsys.readouterr().out
    assert out.count('attribution=independent')==1
    assert out.count('attribution=propagated')==1
    assert 'FAIL guarded_maintenance phase=OPEN operation=enrollment' in out


@pytest.fixture
def uid_helpers():
    # Compile the actual evidence helper bodies without importing Linux-only pwd
    # or initializing the election harness. No statements are reconstructed.
    import ast,json,time,os
    from deployment.local_demo_policy import SERVICES
    tree=ast.parse((ROOT/'scripts/guarded_release_integration.py').read_text())
    selected=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name.startswith('_uid_') or isinstance(n,ast.Assign) and any(isinstance(v,ast.Name) and v.id.startswith('UID_') for v in n.targets)]
    scope=dict(Path=Path,json=json,time=time,os=os,SERVICES=SERVICES,transition=t)
    exec(compile(ast.Module(body=selected,type_ignores=[]),'actual-uid-evidence','exec'),scope)
    return scope


@pytest.fixture
def uid_proc_fixture(uid_helpers,tmp_path):
    from types import SimpleNamespace
    from deployment.local_demo_policy import canonical
    g=uid_helpers;proc=tmp_path;boot='synthetic-boot'
    samples={101:dict(start=1,uid=999,state='S',pidns=(1,11),userns=(1,1),mapping='0 0 4294967295'),
             102:dict(start=2,uid=999,state='S',pidns=(1,12),userns=(1,1),mapping='0 0 4294967295')}
    for pid in samples:(proc/str(pid)).mkdir()
    g['_uid_read']=lambda *a,**k:boot
    g['_uid_sample']=lambda pid,proc=None:samples.get(pid)
    anchors=g['_uid_anchors']({kind:canonical({'container_pid':pid}) for kind,pid in [('ra',101),('voting',102)]},proc,before=1000)
    def add(pid=103,**changes):
        (proc/str(pid)).mkdir(exist_ok=True)
        samples[pid]=dict(start=pid,uid=62099,state='S',pidns=(1,11),userns=(1,1),mapping='0 0 4294967295',**{})
        samples[pid].update(changes)
    runtime={'accounts':{'admin':[62099,62099],'ra_a':[62099,62099],'SECRET_CANARY':[62099,62099]},'relay_accounts':{}}
    return SimpleNamespace(g=g,proc=proc,samples=samples,anchors=anchors,add=add,runtime=runtime)


@pytest.mark.parametrize('namespace',['ra','voting','other','unknown'])
@pytest.mark.parametrize('mapping',['identity','remapped','unknown'])
@pytest.mark.parametrize('zombie',[False,True])
def test_uid_origin_classification(uid_proc_fixture,namespace,mapping,zombie):
    f=uid_proc_fixture;ns={'ra':(1,11),'voting':(1,12),'other':(1,13),'unknown':None}[namespace]
    f.add(pidns=ns,mapping={'identity':'0 0 4294967295','remapped':'0 100000 65536','unknown':None}[mapping],state='Z' if zombie else 'S')
    out=f.g['_uid_observe'](f.runtime,f.anchors,f.proc)
    assert out['matches']==1 and [r['role'] for r in out['roles']]==['admin','ra_a']
    for row in out['roles']:
        assert row['matches']==1 and row['zombie' if zombie else 'non_zombie']==1
        assert row[namespace+'_namespace']==1
        assert row[{'identity':'identity_mapped','remapped':'remapped','unknown':'unknown_mapping'}[mapping]]==1
    assert out['executable_identity']=='not_observed'
    assert 'SECRET_CANARY' not in str(out)


@pytest.mark.parametrize('failure',['disappeared','anchor_changed','namespace_unavailable'])
def test_uid_origin_uncertainty(uid_proc_fixture,failure):
    f=uid_proc_fixture;f.add()
    if failure=='disappeared':f.samples[103]=None
    elif failure=='namespace_unavailable':f.samples[103]['pidns']=None
    else:f.samples[101]['start']=100
    out=f.g['_uid_observe'](f.runtime,f.anchors,f.proc)
    assert out['completeness']=='partial'
    assert not any(row['ra_namespace'] or row['voting_namespace'] for row in out['roles'])


def test_uid_origin_caps_and_suppression(uid_proc_fixture):
    f=uid_proc_fixture
    for pid in range(103,109):f.add(pid)
    f.g['UID_MATCH_LIMIT']=2
    out=f.g['_uid_observe'](f.runtime,f.anchors,f.proc)
    assert out['matches']==2 and out['completeness']=='partial'
    safe=f.g['_uid_safe_report']({'completeness':'SECRET_CANARY','scanned':10**9,'matches':-1,'roles':{'SECRET_CANARY':{'matches':3},'admin':{'matches':10**9,'ra_namespace':'SECRET_CANARY'}}})
    assert 'SECRET_CANARY' not in str(safe) and safe['scanned']==f.g['UID_SCAN_LIMIT'] and safe['matches']==0
    assert safe['roles'][0]['matches']==2 and safe['roles'][0]['ra_namespace']==0


@pytest.mark.parametrize('related',[False,True])
def test_uid_observer_failure_does_not_replace_refusal(uid_helpers,capsys,related):
    g=uid_helpers;calls=[]
    def fail(*args):calls.append(1);raise ValueError('SECRET_CANARY')
    g['_uid_observe']=fail
    error=ReviewRefused('LIFECYCLE');error.transition_check='quiescence_live_service_uid' if related else 'enroll_guard_2'
    with pytest.raises(ReviewRefused) as caught:
        try:raise error
        except ReviewRefused as original:
            g['_uid_refusal_evidence'](original,{},None)
            raise
    assert caught.value is error and len(calls)==int(related)
    out=capsys.readouterr().out
    assert 'SECRET_CANARY' not in out
    assert ('completeness' in out)==related


def test_uid_emitter_rejects_invalid_observer_fields(uid_helpers,capsys):
    g=uid_helpers;g['_uid_observe']=lambda *a:{'completeness':'SECRET_CANARY','roles':[{'role':'SECRET_CANARY','matches':3},{'role':'admin','matches':10**9,'ra_namespace':'SECRET_CANARY'}]}
    error=ReviewRefused('LIFECYCLE');error.transition_check='quiescence_live_service_uid'
    g['_uid_refusal_evidence'](error,{},None)
    out=capsys.readouterr().out;assert 'SECRET_CANARY' not in out and 'not_observed' in out


@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0,reason='Linux procfs and numeric UID fixture')
def test_uid_actual_linux_namespace_and_zombie(uid_helpers):
    import signal,time
    g=uid_helpers
    current=g['_uid_sample'](os.getpid());assert current is not None and current['pidns'] is not None
    assert g['_uid_mapping'](current['mapping']) in {'identity_mapped','remapped'}
    child=subprocess.Popen([sys.executable,'-B','-c','pass'],user=62099,group=62099,extra_groups=[],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(200):
            sample=g['_uid_sample'](child.pid)
            if sample is not None and sample['state']=='Z':break
            time.sleep(.01)
        else:pytest.fail('Owned fixture did not become zombie')
        assert sample['uid']==62099 and sample['state']=='Z'
    finally:child.wait(timeout=10)
    assert g['_uid_sample'](child.pid) is None


@pytest.mark.parametrize('change',['start','uid'])
def test_uid_sample_identity_change_is_unknown(uid_helpers,tmp_path,change):
    g=uid_helpers;folder=tmp_path/'77';(folder/'ns').mkdir(parents=True)
    for name in ('pid','user'):(folder/'ns'/name).touch()
    calls={'stat':0,'status':0}
    def read(path,limit=16384):
        name=path.name
        if name=='stat':
            calls['stat']+=1;start=calls['stat'] if change=='start' else 1
            return '77 (synthetic) '+' '.join(['S']+['0']*18+[str(start)])
        if name=='status':
            calls['status']+=1;uid=62099+(calls['status']-1 if change=='uid' else 0)
            return 'Uid: '+str(uid)+' 0 0 0\nState: S\n'
        return '0 0 4294967295'
    g['_uid_read']=read
    assert g['_uid_sample'](77,tmp_path) is None


def test_uid_anchor_changes_during_observation(uid_proc_fixture):
    f=uid_proc_fixture;f.add();original=f.g['_uid_sample'];calls=[0]
    def sample(pid,proc=None):
        value=original(pid,proc)
        if pid==101:
            calls[0]+=1
            if calls[0]>1:return dict(value,start=100)
        return value
    f.g['_uid_sample']=sample
    out=f.g['_uid_observe'](f.runtime,f.anchors,f.proc)
    assert out['completeness']=='partial'
    for row in out['roles']:
        assert row['unknown_namespace']==row['matches']
        assert row['ra_namespace']==row['voting_namespace']==row['other_namespace']==0


def test_uid_scan_and_time_caps(uid_proc_fixture):
    from types import SimpleNamespace
    f=uid_proc_fixture
    for pid in range(103,110):f.add(pid)
    f.g['UID_SCAN_LIMIT']=2
    out=f.g['_uid_observe'](f.runtime,f.anchors,f.proc)
    assert out['scanned']<=2 and out['completeness']=='partial'
    ticks=iter([0,2]);f.g['time']=SimpleNamespace(monotonic=lambda:next(ticks))
    out=f.g['_uid_observe'](f.runtime,f.anchors,f.proc)
    assert out['scanned']==0 and out['completeness']=='partial'



def test_uid_unverified_or_reused_endpoint_pid_stays_unknown(uid_proc_fixture):
    from deployment.local_demo_policy import canonical
    f=uid_proc_fixture;endpoints={kind:canonical({'container_pid':pid}) for kind,pid in [('ra',101),('voting',102)]}
    assert f.g['_uid_anchors'](endpoints,f.proc) is None
    f.samples[101]['start']=1000
    anchors=f.g['_uid_anchors'](endpoints,f.proc,before=1000)
    assert anchors['ra'][1] is None
    f.add()
    out=f.g['_uid_observe'](f.runtime,anchors,f.proc)
    assert out['completeness']=='partial'
    assert all(row['unknown_namespace']==row['matches'] for row in out['roles'])


@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0,reason='Linux real process origin fixture')
def test_uid_real_live_process_origin(uid_helpers,capsys):
    import signal,json
    g=uid_helpers;runtime={'accounts':{'admin':[62099,62099]},'relay_accounts':{},'signer':'/unused'}
    child=subprocess.Popen([sys.executable,'-B','-c','import time;time.sleep(60)'],user=62099,group=62099,extra_groups=[],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    fd=os.pidfd_open(child.pid)
    try:
        with pytest.raises(ReviewRefused) as caught:t.quiescent(runtime)
        assert caught.value.transition_check=='quiescence_live_service_uid'
        g['_uid_refusal_evidence'](caught.value,runtime,None)
        out=capsys.readouterr().out
        report=json.loads(out.split('INFO guarded_uid_origin ',1)[1])
        assert report['completeness']=='partial' and report['matches']>=1
        row=next(row for row in report['roles'] if row['role']=='admin')
        assert row['unknown_namespace']==row['matches']
        assert report['executable_identity']=='not_observed'
    finally:signal.pidfd_send_signal(fd,signal.SIGTERM);child.wait(timeout=10);os.close(fd)



def test_uid_trigger_inspection_failure_is_silent(uid_helpers,monkeypatch,capsys):
    error=ReviewRefused('ROLE')
    monkeypatch.setattr(t,'refusal_details',lambda *a:(_ for _ in ()).throw(ValueError('SECRET_CANARY')))
    uid_helpers['_uid_refusal_evidence'](error,{},None)
    assert capsys.readouterr().out==''



def test_uid_actual_enrollment_hook_preserves_original(uid_helpers,capsys):
    import ast
    from types import SimpleNamespace
    from unittest.mock import Mock
    from scripts.guarded_full_election_e2e import MaintenanceDiagnostics
    source=ast.parse((ROOT/'scripts/guarded_release_integration.py').read_text())
    call=next(n for n in ast.walk(source) if isinstance(n,ast.With) and any(isinstance(i.context_expr,ast.Call) and any(isinstance(a,ast.Constant) and a.value=='enrollment' for a in i.context_expr.args) for i in n.items))
    error=ReviewRefused('LIFECYCLE');error.transition_check='quiescence_live_service_uid'
    observer=Mock(side_effect=ValueError('SECRET_CANARY'));uid_helpers['_uid_observe']=observer
    diagnostic=MaintenanceDiagnostics();manager=SimpleNamespace(enroll=Mock(side_effect=error))
    scope=dict(self=SimpleNamespace(diagnostics=diagnostic),phase='OPEN',manager=manager,
        old=None,old_path=None,runtime_path=None,python=None,password=None,confirmation='synthetic',
        transition=t,_uid_refusal_evidence=uid_helpers['_uid_refusal_evidence'],runtime={},origin_anchors=None)
    with pytest.raises(ReviewRefused) as caught:exec(compile(ast.Module(body=[call],type_ignores=[]),'actual-enrollment-evidence-hook','exec'),scope)
    assert caught.value is error and diagnostic.first_error is error
    assert observer.call_count==manager.enroll.call_count==1
    out=capsys.readouterr().out;assert 'completeness' in out and 'SECRET_CANARY' not in out



def test_fixture_allocator_exclusions_and_exhaustion():
    from scripts import guarded_election_services as s
    selected=s.fixture_select({30000},{30001},[(30002,30005)])
    assert len(selected)==12 and len(set(selected.values()))==12 and min(selected.values())==30005
    assert not set(selected.values())&s.FIXTURE_RESERVED
    for pool in ([999,61001,62099],range(30000,30011),iter([999]*1000)):
        with pytest.raises(ReviewRefused):s.fixture_select(set(),set(),[],pool=pool)


@pytest.mark.parametrize('raw,inside,expected',[('0 0 4294967295',999,999),('0 100000 65536',999,100999),('0 30000 65536',0,30000)])
def test_fixture_namespace_id_translation(raw,inside,expected):
    from scripts.guarded_election_services import fixture_map
    assert fixture_map(raw,inside)==expected


@pytest.mark.parametrize('raw',['','SECRET_CANARY','0 1 1','0 100000 65536\n0 200000 65536','0 0 0'])
def test_fixture_unknown_maps_refused(raw):
    from scripts.guarded_election_services import fixture_map
    with pytest.raises(ReviewRefused):fixture_map(raw,999)


@pytest.fixture
def identity_preflight_lab(monkeypatch):
    from scripts import guarded_election_services as s
    from types import SimpleNamespace
    monkeypatch.setattr(s,'authorize',lambda:None)
    accounts={r:(30000+i,30000+i) for i,r in enumerate(s.FIXTURE_ROLES)}
    monkeypatch.setattr(s,'fixture_accounts',lambda:accounts)
    samples={101:dict(start=1,uids={999},gids={999},primary_gids={999},supplementary_gids=set(),maps=('0 0 4294967295','0 0 4294967295'),ns=(11,1)),102:dict(start=2,uids={999},gids={999},primary_gids={999},supplementary_gids=set(),maps=('0 0 4294967295','0 0 4294967295'),ns=(12,1)),103:dict(start=3,uids={30000},gids={30000},primary_gids={30000},supplementary_gids=set(),maps=('0 0 4294967295','0 0 4294967295'),ns=(10,1))}
    monkeypatch.setattr(s,'fixture_process',lambda pid:dict(samples[pid]))
    monkeypatch.setattr(s,'observe',lambda *a:ref)
    endpoints={'ra':SimpleNamespace(container_pid=101),'voting':SimpleNamespace(container_pid=102)}
    calls=[]
    transport=SimpleNamespace(verify=lambda kind:None,_collect=lambda kind:(calls.append(kind) or endpoints[kind]),children={})
    ref=SimpleNamespace(service='relay_ra',start_ticks=3)
    transport.children={'ra':SimpleNamespace(process=SimpleNamespace(pid=103,poll=lambda:None),ref=ref)}
    class Entries:
        def __enter__(self):return iter([SimpleNamespace(name=str(pid)) for pid in samples])
        def __exit__(self,*a):pass
    monkeypatch.setattr(s.os,'scandir',lambda path:Entries())
    return SimpleNamespace(s=s,accounts=accounts,samples=samples,transport=transport,calls=calls,endpoints=endpoints,plan={'postgres_image':s.FIXTURE_IMAGE,'identifiers':{'profile':'synthetic'}})


def test_preflight_running_relays_and_fresh_instances(identity_preflight_lab,capsys):
    f=identity_preflight_lab;f.s.fixture_identity_preflight(f.plan,f.transport)
    assert 'checkpoint=verified' in capsys.readouterr().out
    f.endpoints['ra']=__import__('types').SimpleNamespace(container_pid=201)
    f.samples[201]=dict(f.samples[101],uids={30999},gids={30999},primary_gids={30999},supplementary_gids=set(),maps=('0 30000 65536','0 30000 65536'),ns=(21,2))
    with pytest.raises(ReviewRefused):f.s.fixture_identity_preflight(f.plan,f.transport)
    assert 'category=conflict' in capsys.readouterr().out and len(f.calls)>=5


@pytest.mark.parametrize('failure',['overlap','unknown','changed','foreign_live'])
def test_preflight_refuses_conflicts_and_unknown(identity_preflight_lab,capsys,monkeypatch,failure):
    f=identity_preflight_lab
    if failure=='overlap':f.accounts['relay_ra']=(999,999)
    elif failure=='unknown':f.samples[101]['maps']=('0 0 1','0 0 1')
    elif failure=='foreign_live':f.transport.children={}
    else:
        original=f.s.fixture_process;calls=[0]
        def sample(pid):
            value=original(pid)
            if pid==101:
                calls[0]+=1
                if calls[0]>1:value=dict(value,start=999)
            return value
        monkeypatch.setattr(f.s,'fixture_process',sample)
    with pytest.raises(ReviewRefused):f.s.fixture_identity_preflight(f.plan,f.transport)
    out=capsys.readouterr().out
    assert 'FAIL guarded_identity category=' in out and 'checkpoint=verified' not in out
    assert 'SECRET_CANARY' not in out


def test_preflight_remapped_nonoverlap(identity_preflight_lab,capsys):
    f=identity_preflight_lab
    for pid in (101,102):f.samples[pid]=dict(f.samples[pid],uids={100999},gids={100999},primary_gids={100999},supplementary_gids=set(),maps=('0 100000 65536','0 100000 65536'))
    f.s.fixture_identity_preflight(f.plan,f.transport)
    assert 'checkpoint=verified' in capsys.readouterr().out



@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0,reason='Isolated Linux shadow-tools fixture')
@pytest.mark.parametrize('failure',[False,True])
def test_actual_shadow_fixture_provisioning(monkeypatch,tmp_path,capsys,failure):
    import pwd,grp,subprocess,os
    from types import SimpleNamespace
    from scripts import guarded_election_services as s
    root=tmp_path/'shadow-root';etc=root/'etc';etc.mkdir(parents=True)
    (etc/'passwd').write_text('root:x:0:0:synthetic:/root:/bin/sh\nexisting:x:30000:30001:synthetic:/nonexistent:/usr/sbin/nologin\n')
    (etc/'group').write_text('root:x:0:\nexisting:x:30001:\n')
    (etc/'shadow').write_text('root:!:0:0:99999:7:::\n');(etc/'shadow').chmod(0o600)
    (etc/'gshadow').write_text('root:!::\n');(etc/'gshadow').chmod(0o600)
    (etc/'login.defs').write_text('SYS_UID_MIN 101\nSYS_UID_MAX 999\nSYS_GID_MIN 101\nSYS_GID_MAX 999\nUID_MIN 1000\nGID_MIN 1000\nUSERGROUPS_ENAB yes\n')
    def users():
        return [SimpleNamespace(pw_name=p[0],pw_uid=int(p[2]),pw_gid=int(p[3]),pw_dir=p[5],pw_shell=p[6]) for p in (line.split(':') for line in (etc/'passwd').read_text().splitlines())]
    def groups():
        return [SimpleNamespace(gr_name=p[0],gr_gid=int(p[2]),gr_mem=p[3].split(',') if p[3] else []) for p in (line.split(':') for line in (etc/'group').read_text().splitlines())]
    def user(name):
        for value in users():
            if value.pw_name==name:return value
        raise KeyError(name)
    monkeypatch.setattr(pwd,'getpwall',users);monkeypatch.setattr(pwd,'getpwnam',user)
    monkeypatch.setattr(grp,'getgrall',groups);monkeypatch.setattr(grp,'getgrgid',lambda gid:next(g for g in groups() if g.gr_gid==gid))
    monkeypatch.setattr(s,'authorize',lambda:None)
    original_open=os.open
    def open_file(path,*a,**k):
        if str(path)=='/run/evote-hosted-identity.lock':path=tmp_path/'identity.lock'
        return original_open(path,*a,**k)
    monkeypatch.setattr(os,'open',open_file)
    run=subprocess.run;commands=[];created=[0]
    def command(args,**kwargs):
        assert args[0] in {'/usr/sbin/useradd','/usr/sbin/groupadd'}
        commands.append(args)
        if args[0].endswith('useradd'):
            created[0]+=1
            if failure and created[0]==4:return SimpleNamespace(returncode=1)
        return run([args[0],'--root',str(root),*args[1:]],**kwargs)
    monkeypatch.setattr(s.subprocess,'run',command)
    status=s.provision_fixture_accounts();out=capsys.readouterr().out
    assert status==int(failure)
    assert user('existing').pw_uid==30000 and user('existing').pw_gid==30001
    assert all('--uid' in args and '--gid' in args for args in commands if args[0].endswith('useradd'))
    if not failure:
        accounts=s.fixture_accounts();assert len(accounts)==12
        assert not {v[0] for v in accounts.values()}&{999,30000,30001}
        assert all(a==b for a,b in accounts.values())
        assert 'checkpoint=provisioned' in out
    else:assert len([u for u in users() if u.pw_name.startswith('evote_')])==3
    before=len(commands)
    assert s.provision_fixture_accounts()==1 and len(commands)==before
    assert 'Traceback' not in out and 'SECRET_CANARY' not in out


def test_actual_early_preflight_precedes_journey(identity_preflight_lab,monkeypatch):
    import ast
    from scripts import guarded_full_election_e2e as gate
    f=identity_preflight_lab;f.accounts['relay_ra']=(999,999)
    source=ast.parse((ROOT/'scripts/guarded_full_election_e2e.py').read_text())
    fn=next(n for n in source.body if isinstance(n,ast.FunctionDef) and n.name=='election')
    index=next(i for i,n in enumerate(fn.body) if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=='fixture_identity_preflight')
    scope=dict(authorize=lambda:None,validate_plan=lambda p:None,fixture_identity_preflight=f.s.fixture_identity_preflight,
        context={'plan':f.plan,'setup':None,'factories':None,'transport':f.transport})
    with pytest.raises(ReviewRefused):exec(compile(ast.Module(body=fn.body[:index+1],type_ignores=[]),'actual-early-preflight','exec'),scope)
    assert all(not any(isinstance(c,ast.Call) and isinstance(c.func,ast.Name) and c.func.id=='_materials' for c in ast.walk(n)) for n in fn.body[:index+1])



@pytest.mark.skipif(sys.platform!='linux',reason='Linux pwd/grp identity snapshot')
def test_host_identity_snapshot_reserves_unregistered_process_and_maps(monkeypatch):
    import pwd,grp
    from types import SimpleNamespace
    from scripts import guarded_election_services as s
    monkeypatch.setattr(pwd,'getpwall',lambda:[]);monkeypatch.setattr(grp,'getgrall',lambda:[])
    original=Path.exists
    monkeypatch.setattr(Path,'exists',lambda p:False if str(p) in {'/etc/subuid','/etc/subgid'} else original(p))
    class Entries:
        def __enter__(self):return iter([SimpleNamespace(name='123')])
        def __exit__(self,*a):pass
    monkeypatch.setattr(s.os,'scandir',lambda *a:Entries())
    monkeypatch.setattr(s,'fixture_process',lambda pid:dict(uids={30000},gids={30001},maps=('0 100000 65536','0 200000 65536')))
    snapshot=s.fixture_host_snapshot();assert 30000 in snapshot[0] and 30001 in snapshot[1]
    selected=s.fixture_select(*snapshot,pool=[100999,200999,*range(30002,30014)])
    assert set(selected.values())==set(range(30002,30014))
    monkeypatch.setattr(s,'fixture_process',lambda pid:(_ for _ in ()).throw(PermissionError('SECRET_CANARY')))
    with pytest.raises(PermissionError):s.fixture_host_snapshot()



@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0,reason='Isolated original shadow allocation reproduction')
def test_rejected_implicit_uid_999_mechanism(tmp_path):
    from scripts import guarded_election_services as s
    root=tmp_path/'implicit-root';etc=root/'etc';etc.mkdir(parents=True)
    (etc/'passwd').write_text('root:x:0:0:synthetic:/root:/bin/sh\n')
    (etc/'group').write_text('root:x:0:\n')
    (etc/'shadow').write_text('root:!:0:0:99999:7:::\n');(etc/'shadow').chmod(0o600)
    (etc/'gshadow').write_text('root:!::\n');(etc/'gshadow').chmod(0o600)
    (etc/'login.defs').write_text('SYS_UID_MIN 101\nSYS_UID_MAX 999\nSYS_GID_MIN 101\nSYS_GID_MAX 999\nUID_MIN 1000\nGID_MIN 1000\nUSERGROUPS_ENAB yes\n')
    result=subprocess.run(['/usr/sbin/useradd','--root',str(root),'--system','--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin','evote_relay_ra'],capture_output=True)
    assert result.returncode==0
    legacy=int(next(row for row in (etc/'passwd').read_text().splitlines() if row.startswith('evote_relay_ra:')).split(':')[2])
    assert legacy==s.fixture_map('0 0 4294967295',999)==999
    corrected=s.fixture_select({0},{0},[])
    assert legacy not in corrected.values() and len(set(corrected.values()))==12



@pytest.mark.parametrize('remapped',[False,True])
def test_pinned_postgres_supplementary_groups_disjoint(identity_preflight_lab,capsys,remapped):
    f=identity_preflight_lab;base=100000 if remapped else 0
    mapping='0 '+str(base)+' 65536'
    for pid in (101,102):f.samples[pid]=dict(f.samples[pid],uids={base+999},gids={base+999,base+101},primary_gids={base+999},supplementary_gids={base+101},maps=(mapping,mapping))
    f.s.fixture_identity_preflight(f.plan,f.transport)
    assert 'checkpoint=verified' in capsys.readouterr().out


@pytest.mark.parametrize('remapped',[False,True])
@pytest.mark.parametrize('observed',[False,True])
def test_pinned_supplementary_group_conflict_is_refused(identity_preflight_lab,capsys,remapped,observed):
    f=identity_preflight_lab;base=100000 if remapped else 0;mapping='0 '+str(base)+' 65536'
    for pid in (101,102):f.samples[pid]=dict(f.samples[pid],uids={base+999},gids={base+999}|({base+101} if observed else set()),primary_gids={base+999},supplementary_gids={base+101} if observed else set(),maps=(mapping,mapping))
    f.accounts['web_admin']=(30100,base+101)
    with pytest.raises(ReviewRefused):f.s.fixture_identity_preflight(f.plan,f.transport)
    out=capsys.readouterr().out
    assert 'category=conflict' in out and 'checkpoint=verified' not in out


@pytest.mark.parametrize('failure',['wrong_primary','supplement_cannot_compensate','missing_primary','missing_supplement','inconsistent_union','invalid_group','missing_map','changed_groups'])
def test_pinned_primary_and_supplementary_evidence_refused(identity_preflight_lab,capsys,monkeypatch,failure):
    f=identity_preflight_lab
    for pid in (101,102):f.samples[pid]=dict(f.samples[pid],gids={999,101},primary_gids={999},supplementary_gids={101})
    sample=f.samples[101]
    if failure=='wrong_primary':sample.update(primary_gids={998},gids={998,101})
    elif failure=='supplement_cannot_compensate':sample.update(primary_gids={101},supplementary_gids={999})
    elif failure=='missing_primary':sample.pop('primary_gids')
    elif failure=='missing_supplement':sample.pop('supplementary_gids')
    elif failure=='inconsistent_union':sample['gids']={999}
    elif failure=='invalid_group':sample.update(supplementary_gids={'SECRET_CANARY'})
    elif failure=='missing_map':sample['maps']=('0 0 1000','0 0 100\n999 999 1')
    else:
        original=f.s.fixture_process;calls=[0]
        def process(pid):
            data=original(pid)
            if pid==101:
                calls[0]+=1
                if calls[0]>1:data=dict(data,supplementary_gids=set(),gids={999})
            return data
        monkeypatch.setattr(f.s,'fixture_process',process)
    with pytest.raises(ReviewRefused):f.s.fixture_identity_preflight(f.plan,f.transport)
    out=capsys.readouterr().out
    assert 'checkpoint=verified' not in out and 'SECRET_CANARY' not in out



@pytest.mark.parametrize('overlap',[False,True])
def test_actual_additional_supplementary_identity_is_checked(identity_preflight_lab,capsys,overlap):
    f=identity_preflight_lab
    for pid in (101,102):f.samples[pid]=dict(f.samples[pid],gids={999,101,30020},primary_gids={999},supplementary_gids={101,30020})
    if overlap:
        f.accounts['web_admin']=(30100,30020)
        with pytest.raises(ReviewRefused):f.s.fixture_identity_preflight(f.plan,f.transport)
        assert 'category=conflict' in capsys.readouterr().out
    else:
        f.s.fixture_identity_preflight(f.plan,f.transport)
        assert 'checkpoint=verified' in capsys.readouterr().out


def test_fixture_process_primary_supplementary_swap_refused(monkeypatch,tmp_path):
    import io
    from scripts import guarded_election_services as s
    folder=tmp_path/'77';(folder/'ns').mkdir(parents=True)
    for name in ('pid','user'):(folder/'ns'/name).touch()
    original=Path.open;calls=[0]
    def open_file(path,*args,**kwargs):
        if path.parent==folder and path.name in {'stat','status','uid_map','gid_map'}:
            if path.name=='stat':data='77 (fixture) '+' '.join(['S']+['0']*18+['1'])
            elif path.name=='status':
                calls[0]+=1;gid,groups=(999,101) if calls[0]==1 else (101,999)
                data='Uid: 999 999 999 999\nGid: '+(' '.join([str(gid)]*4))+'\nGroups: '+str(groups)+'\nState: S\n'
            else:data='0 0 4294967295'
            return io.BytesIO(data.encode())
        return original(path,*args,**kwargs)
    monkeypatch.setattr(Path,'open',open_file)
    with pytest.raises(ReviewRefused):s.fixture_process(77,tmp_path)


@pytest.mark.parametrize('operation',sorted(__import__('scripts.guarded_full_election_e2e',fromlist=['FINAL_OPERATIONS']).FINAL_OPERATIONS))
def test_final_gate_fixed_attribution(operation,capsys):
    from scripts import guarded_full_election_e2e as gate
    error=RuntimeError('SECRET_CANARY')
    with pytest.raises(RuntimeError) as caught:
        with gate.final_operation(operation):raise error
    assert caught.value is error
    out=capsys.readouterr().out
    assert 'operation='+operation+' ' in out and 'SECRET_CANARY' not in out and 'guarded_maintenance' not in out


@pytest.mark.parametrize('actual',[401,True,'SECRET_CANARY',999,None])
def test_final_gate_status_filter(actual,capsys):
    from scripts import guarded_full_election_e2e as gate
    error=AssertionError('SECRET_CANARY');error.http_status=actual
    with pytest.raises(AssertionError) as caught:
        with gate.final_operation('controller_admin_logout',204):raise error
    assert caught.value is error
    out=capsys.readouterr().out
    assert 'expected_status=204' in out and 'actual_status='+('401' if type(actual) is int and actual==401 else 'unknown') in out
    assert 'SECRET_CANARY' not in out


@pytest.mark.parametrize('failure',['observer','formatter','output'])
def test_final_gate_reporting_failure_preserves_primary(monkeypatch,failure,capsys):
    from scripts import guarded_full_election_e2e as gate
    class Error(Exception):
        @property
        def http_status(self):raise ValueError('SECRET_CANARY')
    error=Error('SECRET_CANARY') if failure=='observer' else RuntimeError('SECRET_CANARY')
    def fail(*a,**k):raise ValueError('SECRET_CANARY')
    if failure=='formatter':monkeypatch.setattr(gate,'exception_kind',fail)
    if failure=='output':monkeypatch.setattr(gate,'print',fail,raising=False)
    with pytest.raises(type(error)) as caught:
        with gate.final_operation('admin_acl'):raise error
    assert caught.value is error and 'SECRET_CANARY' not in capsys.readouterr().out


def test_final_gate_invalid_operation_refused(capsys):
    from scripts import guarded_full_election_e2e as gate
    with pytest.raises(ReviewRefused):
        with gate.final_operation('SECRET_CANARY'):pytest.fail('Entered invalid operation')
    assert 'SECRET_CANARY' not in capsys.readouterr().out


@pytest.mark.skipif(sys.platform!='linux',reason='Actual loopback Linux HTTP reproduction')
@pytest.mark.parametrize('mode',['baseline','default','retained','partial','duplicate'])
def test_actual_admin_refresh_and_logout_wiring(mode,monkeypatch,capsys):
    import ast,hashlib,logging
    from types import SimpleNamespace
    from uuid import uuid4
    from backend.admin.auth import AdminAuthentication
    from backend.admin.store import AdminError
    from backend.admin.router import create_admin_app
    from scripts import guarded_full_election_e2e as gate
    from scripts import admin_voter_e2e as guard
    from scripts.real_voting_e2e import http_service
    if mode=='baseline':
        path=os.environ.get('EVOTE_ALIAS_BASELINE_FILE')
        if path and os.geteuid()!=0 and os.environ.get('EVOTE_TEST_OWNED_ALIAS_BASELINE_FILE')==path:
            # Scoped only to the unprivileged synthetic closure subprocess.
            source=_test_owned_alias_bytes(Path(path)).decode()
        else:
            source=__import__('scripts.guarded_release_integration',fromlist=['alias_baseline']).alias_baseline(Path(path)).decode() if path else __import__('scripts.guarded_release_integration',fromlist=['alias_baseline_blob']).alias_baseline_blob().decode()
    else:source=(ROOT/'scripts/guarded_full_election_e2e.py').read_text()
    tree=ast.parse(source);election=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='election')
    retain=next(n for n in ast.walk(election) if isinstance(n,ast.FunctionDef) and n.name=='retain')
    loop=next(n for n in ast.walk(election) if isinstance(n,ast.For) and ((isinstance(n.target,ast.Tuple) and ast.unparse(n.target)=='(owner, bearer)') if mode!='baseline' else (isinstance(n.target,ast.Name) and n.target.id=='bearer')))
    def execute(nodes,scope):
        wrapper=ast.FunctionDef(name='_actual_wiring',args=ast.arguments(posonlyargs=[],args=[],kwonlyargs=[],kw_defaults=[],defaults=[]),body=[ast.Global(names=['token','tally_token']),*nodes],decorator_list=[])
        exec(compile(ast.fix_missing_locations(ast.Module(body=[wrapper],type_ignores=[])),'actual-harness-wiring','exec'),scope)
        scope['_actual_wiring']()
    class Store:
        def __init__(self):self.active=set();self.actor=uuid4()
        def call(self,name,*args):
            digest=args[-1]
            if name=='login':self.active.add(digest)
            elif digest not in self.active:raise AdminError(401)
            elif name=='logout':self.active.remove(digest);return None
            return {'admin_id':str(self.actor),'role':'ELECTION_ADMIN'}
    store=Store();salt=bytes(16);password='synthetic-only';username='synthetic-admin'
    digest=hashlib.scrypt(password.encode(),salt=salt,n=2**14,r=8,p=1,dklen=32)
    auth=lambda:AdminAuthentication(store,store.actor,username,salt,digest)
    statuses=[];calls=[0];voter_refresh=[];tally_refresh=[]
    lifecycle_capability=object();maintenance_calls=[]
    def maintenance(phase,**values):
        if mode!='baseline':
            assert values['lifecycle_bootstrap'] is lifecycle_capability
        else:
            assert 'lifecycle_bootstrap' not in values  # Preserve the pinned historical contract.
        maintenance_calls.append(phase)
    with http_service(create_admin_app(SimpleNamespace(auth=auth()))) as origin:
        def login():return guard.http(origin,'/api/v1/admin/auth/login',200,method='POST',data={'username':username,'password':password})['access_token']
        token,pub=login(),login()
    with http_service(create_admin_app(SimpleNamespace(auth=auth()))) as origin:
        def request(*a,**k):
            if '/ra/' in a[1]:voter_refresh.append(a[1]);return {'access_token':'synthetic-voter-refreshed'}
            if a[1].endswith('/login'):
                calls[0]+=1
                if mode=='partial' and calls[0]==2:raise RuntimeError('SECRET_CANARY')
                if mode=='duplicate':return {'access_token':token}
            try:r=guard.http(*a,**k);statuses.append(a[2]);return r
            except AssertionError as e:statuses.append(e.http_status);raise
        def tally(*a,**k):tally_refresh.append(a[1]);return {'access_token':'synthetic-tally-refreshed'}
        scope=dict(guard=SimpleNamespace(http=request),journey=SimpleNamespace(tally_http=tally),final_operation=gate.final_operation,require=gate.require,admin_origin=origin,token=token,publication=SimpleNamespace(token=pub),payload={'verifiers':{'admin':{'username':username},'tally':{'username':'synthetic'}}},admin_password=password,tally_password=password,tally_token='old',tally_origin=origin,authenticated=[(origin,'old',None,username,password)],maintenance=maintenance,phase='OPEN')
        scope.update({n:None for n in ('plan','custody_setup','apps','closure','directory','setup','factories','transport','evidence','mirror')});scope['context']={'passwords':{},'lifecycle_bootstrap':lifecycle_capability}
        refresh=[n for n in retain.body if not isinstance(n,ast.Nonlocal)]
        if mode in ('partial','duplicate'):
            with pytest.raises(RuntimeError if mode=='partial' else ReviewRefused):execute(refresh,scope)
            assert scope['token']==token and scope['publication'].token==pub and not tally_refresh and not voter_refresh
        else:
            if mode!='default':
                for phase in ('OPEN','CLOSED','TALLIED','PUBLISHED'):
                    scope['phase']=phase;execute(refresh,scope)
                    assert (scope['token']==scope['publication'].token)==(mode=='baseline')
                assert len(tally_refresh)==len(voter_refresh)==4
            statuses.clear()
            if mode=='baseline':
                with pytest.raises(AssertionError):execute([loop],scope)
                assert statuses==[204,401,401]
            else:
                execute([loop],scope);assert statuses==[204,401,204,401]
    assert maintenance_calls==([] if mode=='default' else ['OPEN'] if mode in ('partial','duplicate')
        else ['OPEN','CLOSED','TALLIED','PUBLISHED'])
    assert 'SECRET_CANARY' not in capsys.readouterr().out


@pytest.mark.skipif(sys.platform!='linux',reason='Linux asset ownership and no-follow controls')
@pytest.mark.parametrize('mode',['missing','modified','wrong','writable','symlink'])
def test_alias_asset_refused(tmp_path,mode):
    from scripts import guarded_release_integration as release
    path=tmp_path/'alias-baseline.py'
    if mode!='missing':
        path.write_bytes(b'altered-baseline');path.chmod(0o444)
    if mode=='writable':path.chmod(0o644)
    if mode=='symlink':
        target=tmp_path/'target';path.rename(target);path.symlink_to(target)
    with pytest.raises((ReviewRefused,OSError)):release.linux_environment(tmp_path)


@pytest.mark.skipif(sys.platform!='linux',reason='Actual Linux clean-export subprocess')
def test_linux_tests_supplies_verified_alias_asset(tmp_path,monkeypatch):
    import shutil
    from types import SimpleNamespace
    from scripts import guarded_release_integration as release
    from scripts import guarded_election_services as services
    supplied=os.environ.get('EVOTE_ALIAS_BASELINE_FILE')
    if supplied:
        raw=release.alias_baseline(Path(supplied))
    else:
        raw=release.alias_baseline_blob()
    source=tmp_path/'verified-baseline.py';source.write_bytes(raw);source.chmod(0o444)
    if os.geteuid()!=0:
        # Only this synthetic, current-user-owned closure is substituted.
        # Production and supplied registered assets retain root verification.
        def fixture_verify(path):
            assert path.is_relative_to(tmp_path)
            return _test_owned_alias_bytes(path)
        monkeypatch.setattr(release,'alias_baseline',fixture_verify)
        import stat
        def fixture_identity(path):
            assert path.is_relative_to(tmp_path)
            info=path.lstat();assert info.st_uid==os.geteuid()
            assert stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink==1)
            return info.st_dev,info.st_ino,stat.S_IFMT(info.st_mode)
        monkeypatch.setattr(services,'identity',fixture_identity)
    closure_root=tmp_path/'code';closure_root.mkdir()
    shutil.copytree(ROOT,closure_root/'source',ignore=shutil.ignore_patterns('__pycache__','.pytest_cache','.git'))
    closure=SimpleNamespace(root=closure_root,verify=lambda:release.alias_baseline(closure_root/'alias-baseline.py'),closed=False)
    def close():closure.closed=True
    closure.close=close
    # Same public file registration/copy semantics; no private runtime fixture.
    writer=services.ExecutionClosure.__new__(services.ExecutionClosure)
    writer.root=closure_root;writer.records={closure_root:services.identity(closure_root)};writer.digests={}
    writer.copy(source,closure_root/'alias-baseline.py')
    monkeypatch.setattr(release.gate,'ExecutionClosure',lambda *a,**k:closure)
    monkeypatch.setattr(release,'new_plan',lambda:{})
    public=tmp_path/'public';public.mkdir()
    monkeypatch.setattr(release.tempfile,'mkdtemp',lambda **k:str(public))
    run=subprocess.run;observed=[]
    def execute(command,*a,**kw):
        if '-m' in command and 'pytest' in command:
            assert kw['env']['EVOTE_ALIAS_BASELINE_FILE']==str(public/'alias-baseline.py')
            assert not (public/'source/.git').exists()
            assert release.alias_baseline(Path(kw['env']['EVOTE_ALIAS_BASELINE_FILE']))==release.alias_baseline(source)
            observed.append(True)
            # Focus only the mandatory baseline regression through the real
            # linux_tests environment/cwd/XML path; dependencies use test Python.
            if os.geteuid()!=0:
                kw['env']['EVOTE_TEST_OWNED_ALIAS_BASELINE_FILE']=str(public/'alias-baseline.py')
            command=[sys.executable,'-B','-m','pytest','-p','no:cacheprovider','tests/test_release_compatibility.py','-k','actual_admin_refresh_and_logout_wiring and baseline','-q',command[-1]]
        return run(command,*a,**kw)
    monkeypatch.setattr(release.subprocess,'run',execute)
    release.linux_tests(Path('/unused-node'),Path('/unused-signer'))
    assert observed==[True] and closure.closed


def _test_owned_alias_bytes(path):
    from scripts import guarded_release_integration as release
    from scripts.guarded_election_services import read_source
    import hashlib,stat
    info=path.lstat()
    assert info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o444
    raw=read_source(path,limit=131072)
    assert hashlib.sha256(raw).hexdigest()==release.ALIAS_BASELINE_SHA256
    return raw


@pytest.mark.skipif(sys.platform!='linux',reason='Linux registered asset contract')
def test_bad_supplied_alias_never_falls_back(tmp_path,monkeypatch):
    from scripts import guarded_release_integration as release
    path=tmp_path/'bad';path.write_bytes(b'bad');path.chmod(0o444)
    monkeypatch.setenv('EVOTE_ALIAS_BASELINE_FILE',str(path))
    monkeypatch.setattr(release,'alias_baseline_blob',lambda:pytest.fail('Git fallback attempted'))
    with pytest.raises(ReviewRefused):test_linux_tests_supplies_verified_alias_asset(tmp_path,monkeypatch)


@pytest.mark.skipif(sys.platform!='linux',reason='Linux raw baseline extraction')
@pytest.mark.parametrize('mode',['missing','blob','content'])
def test_alias_pinned_object_refused(monkeypatch,mode):
    from types import SimpleNamespace
    from scripts import guarded_release_integration as release
    if mode=='missing':
        def failed(*a,**k):raise subprocess.CalledProcessError(128,['git'])
        monkeypatch.setattr(release.subprocess,'run',failed)
    else:
        outputs=iter([b'0'*40] if mode=='blob' else [release.ALIAS_BASELINE_BLOB.encode(),b'bad'])
        monkeypatch.setattr(release.subprocess,'run',lambda *a,**k:SimpleNamespace(stdout=next(outputs)))
    with pytest.raises(subprocess.CalledProcessError if mode=='missing' else ReviewRefused):release.alias_baseline_blob()


@pytest.mark.skipif(sys.platform!='linux',reason='Linux hosted PostgreSQL fixture wiring')
@pytest.mark.parametrize('failure',['none','empty','sql_changed','resources_changed'])
def test_prepared_identity_postgres_continuity_boundary(tmp_path,monkeypatch,failure):
    # Unit wiring only. This is NOT execution against PostgreSQL.
    from types import SimpleNamespace as NS
    from contextlib import contextmanager
    import pwd,grp
    from scripts import guarded_release_integration as r
    monkeypatch.setattr(r.gate,'authorize',lambda:None)
    state={'uid':30001,'after':False};calls=[];volume=tmp_path/'volume';volume.mkdir()
    evidence=tmp_path/'evidence';evidence.mkdir();mirror=tmp_path/'mirror';mirror.mkdir()
    class Connection:
        def rollback(self):pass
        def execute(self,query,args=None):calls.append(query);self.query=query;return self
        def fetchone(self):return ('OPEN',) if 'status::text' in self.query else (0 if failure=='empty' else 2,)
    @contextmanager
    def connect():yield Connection()
    monkeypatch.setattr(r,'snapshot',lambda setup,kind:b'changed' if state['after'] and failure=='sql_changed' else kind.encode())
    monkeypatch.setattr(pwd,'getpwnam',lambda name:NS(pw_name=name,pw_uid=state['uid'],pw_gid=988,pw_dir='/nonexistent',pw_shell='/usr/sbin/nologin'))
    monkeypatch.setattr(grp,'getgrall',lambda:[])
    source=NS(verify_container=lambda kind:None,inspect=lambda *a:{'Mountpoint':str(volume),'Name':'owned'})
    def endpoint(kind):return NS(container_id='changed' if failure=='resources_changed' and state['after'] else kind,network_id='same')
    transport=NS(source=source,_collect=endpoint)
    plan={'identifiers':{'profile':'fixture'},'databases':{k:{'volume':k} for k in ('ra','voting')}}
    context=dict(plan=plan,setup=lambda kind:connect,transport=transport,evidence=evidence,mirror=mirror,
        apps=NS(launches={'admin_transitions':{'election_bundle':{'manifest':{'election_id':'fixture'}}}}))
    manager=NS(verify=lambda *a:({'identity':'unit'},plan,{'accounts':{'voting':[30050,988]}}),identity_origin=lambda n:'unit',active=lambda:('unit',{}))
    def operation():state.update(uid=30050,after=True);return manager,'unit','python'
    if failure=='none':assert r.identity_postgres_continuity('OPEN',context,operation)=={'identity':'unit'}
    else:
        with pytest.raises(ReviewRefused):r.identity_postgres_continuity('OPEN',context,operation)
    assert 'SET TRANSACTION READ ONLY' in calls
    if failure=='empty':assert not state['after']


def test_exact_twentieth_controller_path_and_previous_nineteen(manifests,monkeypatch):
    old,_,final=manifests;name='scripts/guarded_local_runtime_ci.py'
    previous=deepcopy(final);previous['files'][name]=old['files'][name]
    require_set=t.SOURCE_CHANGES-{name}
    with monkeypatch.context() as scope:
        scope.setattr(t,'SOURCE_CHANGES',require_set)
        t.release_changes(old,previous)
        with pytest.raises(ReviewRefused):t.release_changes(old,final)
    t.release_changes(old,final)
    assert len(t.SOURCE_CHANGES)==20
    extra=deepcopy(final);extra['files']['scripts/unrelated_native_fixture.py']='0'*64
    with pytest.raises(ReviewRefused):t.release_changes(old,extra)


@pytest.fixture
def lifecycle_capability(monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace as NS
    from pydantic import SecretStr
    from scripts import guarded_local_runtime_ci as c
    from deployment.local_demo_policy import new_plan
    monkeypatch.setattr(c.ci,'require_ci',lambda:None)
    monkeypatch.setattr(c.os,'geteuid',lambda:0)
    plan=new_plan();ids={'ra':'a'*64,'voting':'b'*64};calls=[]
    passwords={'ra':SecretStr('r'*48),'voting':SecretStr('v'*48)}
    @contextmanager
    def authenticate(p,kind,login,password,**kw):
        assert kind in ids and login=='postgres' and kw['maintenance'] is True
        if password.get_secret_value()!=passwords[kind].get_secret_value():raise ReviewRefused('IDENTITY')
        calls.append(('authenticated',kind));yield object()
    source=NS(plan=plan,ids=ids,verify_container=lambda kind,**kw:calls.append(('container',kind,kw['running'])))
    transport=NS(ids=ids,source=source,verify=lambda kind:None)
    monkeypatch.setattr(c,'raw_connect',authenticate)
    cap=c.RetainedLifecycleBootstrap(plan,transport,passwords)
    return NS(c=c,cap=cap,plan=plan,ids=ids,passwords=passwords,calls=calls,transport=transport)


@pytest.mark.skipif(sys.platform!='linux',reason='Trusted Linux lifecycle capability fixture')
@pytest.mark.parametrize('failure',['none','profile','resource','substitution','closed','action','confirmation','fork_owner','provided_bootstrap'])
def test_retained_bootstrap_capability_binding(lifecycle_capability,monkeypatch,failure):
    from pydantic import SecretStr
    from deployment.local_demo_policy import fingerprint
    from deployment.local_runtime_custody import unseal
    f=lifecycle_capability;plan=deepcopy(f.plan);ids=dict(f.ids)
    if failure=='profile':plan['identifiers']['profile']='00000000-0000-0000-0000-000000000001'
    elif failure=='resource':ids['ra']='c'*64
    elif failure=='substitution':f.cap._passwords['ra']=SecretStr('s'*48)
    elif failure=='closed':f.cap.close()
    elif failure=='fork_owner':f.cap._owner=-1
    action='create-containers' if failure=='action' else 'start-containers'
    confirmation='bad' if failure=='confirmation' else 'START OWNED DEMO CONTAINERS '+fingerprint(plan)
    password=SecretStr('fixture-encryption-passphrase')
    payload={'setup':{'other':'preserved'},'canary':'not-printed'}
    if failure=='provided_bootstrap':payload['setup']['ra_bootstrap']='substituted'
    def invoke():return f.cap.sealed_custody(plan,ids,payload,password,action=action,confirmation=confirmation)
    if failure=='none':
        cipher=invoke();decoded=unseal(plan,cipher,password)
        assert decoded['setup']=={'other':'preserved','ra_bootstrap':'r'*48,'voting_bootstrap':'v'*48}
        assert payload=={'setup':{'other':'preserved'},'canary':'not-printed'}
        assert f.calls[:2]==[('authenticated','ra'),('authenticated','voting')]
        assert f.calls[2:]==[('container','ra',False),('container','voting',False)]
        assert repr(f.cap)=='<RetainedLifecycleBootstrap>'
    else:
        with pytest.raises(ReviewRefused):invoke()


@pytest.mark.skipif(sys.platform!='linux',reason='Trusted Linux lifecycle capability fixture')
def test_retained_bootstrap_wrong_kind_and_no_serialization(lifecycle_capability):
    import pickle
    from pydantic import SecretStr
    f=lifecycle_capability
    with pytest.raises(ReviewRefused):
        f.c.RetainedLifecycleBootstrap(f.plan,f.transport,{'ra':f.passwords['voting'],'voting':f.passwords['ra']})
    with pytest.raises(ReviewRefused):pickle.dumps(f.cap)


@pytest.mark.skipif(sys.platform!='linux',reason='Actual hosted dispatch wiring')
def test_native_finish_is_mandatory_and_failure_propagates(monkeypatch):
    from scripts import guarded_release_integration as r
    from unittest.mock import Mock
    continuity=r.Continuity();context=object()
    run=Mock(return_value=object())
    factory=Mock(return_value=type('Fixture',(),{'run':staticmethod(run)})())
    monkeypatch.setattr(r,'NativeIdentityFixture',factory)
    with pytest.raises(ReviewRefused):continuity.finish(context=context)
    continuity.phases=['OPEN','CLOSED','TALLIED','PUBLISHED']
    run.side_effect=ReviewRefused('IDENTITY')
    with pytest.raises(ReviewRefused):continuity.finish(context=context)
    assert not continuity.native_complete
    run.side_effect=None;continuity.finish(context=context);assert continuity.native_complete
    with pytest.raises(ReviewRefused):continuity.finish(context=context)


@pytest.mark.skipif(sys.platform!='linux',reason='Actual final election dispatch subtree')
def test_actual_final_acl_precedes_native_finish(tmp_path):
    import ast
    source=ast.parse((ROOT/'scripts/guarded_full_election_e2e.py').read_text())
    election=next(n for n in source.body if isinstance(n,ast.FunctionDef) and n.name=='election')
    calls=[n for n in ast.walk(election) if isinstance(n,ast.Call)]
    acl=next(n for n in calls if isinstance(n.func,ast.Name) and n.func.id=='checkpoint'
        and any(isinstance(a,ast.Constant) and a.value=='acl' for a in n.args))
    finish=next(n for n in calls if isinstance(n.func,ast.Attribute) and n.func.attr=='finish' and isinstance(n.func.value,ast.Name) and n.func.value.id=='maintenance')
    assert finish.lineno>acl.lineno
    expected={'plan','payload','custody_setup','apps','closure','directory','setup','factories',
        'transport','evidence','mirror','passwords','lifecycle_bootstrap'}
    assert {k.arg for k in finish.keywords}==expected
    # Execute the ACTUAL dispatch block, not a separately reconstructed call.
    block=next(n for n in ast.walk(election) if isinstance(n,ast.If) and
        any(isinstance(k,ast.Call) and isinstance(k.func,ast.Attribute) and k.func.attr=='finish' and isinstance(k.func.value,ast.Name) and k.func.value.id=='maintenance' for k in ast.walk(n)))
    from unittest.mock import Mock
    maintenance=Mock();scope={k:object() for k in expected}
    scope.update(maintenance=maintenance,context={'passwords':object(),'lifecycle_bootstrap':object()})
    exec(compile(ast.fix_missing_locations(ast.Module(body=[block],type_ignores=[])),'actual-native-dispatch','exec'),scope)
    maintenance.finish.assert_called_once()
    maintenance.finish.side_effect=ReviewRefused('IDENTITY')
    with pytest.raises(ReviewRefused):exec(compile(ast.fix_missing_locations(ast.Module(body=[block],type_ignores=[])),'actual-native-dispatch','exec'),scope)


@pytest.mark.skipif(sys.platform!='linux',reason='Native continuity oracle wiring')
@pytest.mark.parametrize('failure',['none','sql','resource','evidence'])
def test_native_each_phase_compares_retained_state(monkeypatch,failure):
    from scripts import guarded_release_integration as r
    from types import SimpleNamespace as NS
    f=object.__new__(r.NativeIdentityFixture)
    from contextlib import contextmanager
    @contextmanager
    def connect():
        yield NS(rollback=lambda:None,execute=lambda *a:None)
    f.c={'setup':lambda kind:connect,'plan':{'fixture':'plan'},'passwords':{}};f.python=object();f.before={'ra':b'ra','voting':b'voting'}
    f.cap=NS(verify_started=lambda *a,**k:None);f.transport=NS(ids={},verify=lambda kind:None)
    monkeypatch.setattr(r,'SERVICES',{})
    f.resources={'owned':'same'};f.files={'evidence':'same'}
    f.resource_state=lambda:{'owned':'changed' if failure=='resource' else 'same'}
    f.evidence_state=lambda:{'evidence':'changed' if failure=='evidence' else 'same'}
    monkeypatch.setattr(r,'snapshot',lambda setup,k:b'changed' if failure=='sql' else k.encode())
    f.manager=NS(active=lambda:('generation',{}),verify=lambda *a:({}, {},{}),boundary=lambda *a,**k:{})
    monkeypatch.setattr(r.transition,'runtime_isolation',lambda *a,**k:None)
    if failure=='none':f.compare()
    else:
        with pytest.raises(ReviewRefused):f.compare()


@pytest.mark.skipif(sys.platform!='linux',reason='Fixed native diagnostics')
def test_native_failure_diagnostics_suppress_canary(capsys):
    from scripts import guarded_release_integration as r
    def operation():raise ValueError('PRIVATE_SECRET_CANARY')
    with pytest.raises(ValueError) as error:r.native_step('identity',operation)
    output=capsys.readouterr().out
    assert 'PRIVATE_SECRET_CANARY' not in output and 'operation=identity' in output
    assert error.value.preserve_resources is True


@pytest.mark.skipif(sys.platform!='linux',reason='Mandatory hosted completion accounting')
@pytest.mark.parametrize('complete',[False,True])
def test_native_completion_flag_cannot_be_omitted(monkeypatch,capsys,complete):
    from scripts import guarded_release_integration as r
    from types import SimpleNamespace as NS
    from unittest.mock import Mock
    continuity=NS(phases=['OPEN','CLOSED','TALLIED','PUBLISHED'],native_complete=complete,
        diagnostics=NS(report=Mock()))
    monkeypatch.setattr(r,'Continuity',lambda:continuity)
    monkeypatch.setattr(r.gate,'authorize',lambda:None)
    monkeypatch.setattr(r.gate.guarded,'run',lambda *a,**k:None)
    monkeypatch.setattr(sys,'argv',['guarded_release_integration.py','--node','/usr/bin/true','--signer','/usr/bin/true'])
    assert r.main()==(0 if complete else 1)
    assert ('PASS guarded_release checkpoint=complete' in capsys.readouterr().out)==complete


@pytest.mark.skipif(sys.platform!='linux',reason='Actual private PTY transport')
def test_managed_fixture_pty_keeps_passphrase_private(capsys):
    from scripts import guarded_release_integration as r
    from deployment.local_demo_policy import new_plan,fingerprint
    from pydantic import SecretStr
    from contextlib import contextmanager
    import hashlib
    plan=new_plan();password=SecretStr('PRIVATE_PTY_SECRET_CANARY')
    word='STOP OWNED DEMO CONTAINERS '+fingerprint(plan)
    digest=hashlib.sha256(password.get_secret_value().encode()).hexdigest()
    # Only the secret's digest, never the secret, is put in the synthetic child's argv.
    code="import getpass,hashlib;input("+repr('Type '+word+': ')+");p=getpass.getpass('Custody passphrase: ');assert hashlib.sha256(p.encode()).hexdigest()=="+repr(digest)
    class Manager:
        def active(self):return 'fixture',{}
        def verify(self,*a):return {},plan,{}
        @contextmanager
        def locked(self,**kw):
            assert kw=={'controller':False};yield 123
        def launch(self,python,fd,action):
            assert fd==123 and action=='stop-containers'
            return subprocess.call([sys.executable,'-I','-B','-c',code])
    r.managed_fixture_lifecycle(Manager(),Path(sys.executable),'stop-containers',password)
    assert password.get_secret_value() not in capsys.readouterr().out


@pytest.mark.skipif(sys.platform!='linux',reason='Identity-bound cleanup and primary failure retention')
def test_native_cleanup_retains_primary_failure(monkeypatch):
    from scripts import guarded_release_integration as r
    from types import SimpleNamespace as NS
    from unittest.mock import Mock
    primary=ReviewRefused('IDENTITY');cleanup=OSError('PRIVATE_CLEANUP_CANARY')
    fixture=object.__new__(r.NativeIdentityFixture)
    fixture.c={'setup':object()};fixture.closure=NS(close=Mock())
    fixture.managers=[NS(close=Mock(side_effect=cleanup))]
    fixture.resource_state=lambda:{};fixture.evidence_state=lambda:{}
    monkeypatch.setattr(r,'snapshot',lambda *a:b'snapshot')
    monkeypatch.setattr(r,'identity_postgres_continuity',Mock(side_effect=primary))
    with pytest.raises(ReviewRefused) as error:fixture.run()
    assert error.value is primary and cleanup in primary.cleanup_failures
    assert primary.preserve_resources is True
    fixture.closure.close.assert_not_called()


@pytest.mark.skipif(sys.platform!='linux',reason='Native fixture eligibility refusal before mutation')
@pytest.mark.parametrize('failure',['uid','gid','other_account','occupied_destination'])
def test_native_fixture_eligibility_never_mutates_unverified_account(monkeypatch,failure):
    from scripts import guarded_release_integration as r,guarded_election_services as services
    from types import SimpleNamespace as NS
    from unittest.mock import Mock
    f=object.__new__(r.NativeIdentityFixture)
    f.accounts={'voting':(30003,30003),'admin':(30002,30002)};f.original=f.accounts['voting']
    current=dict(f.accounts)
    if failure=='uid':current['voting']=(30004,30003)
    elif failure=='gid':current['voting']=(30003,30004)
    elif failure=='other_account':current['admin']=(30004,30004)
    monkeypatch.setattr(r.gate,'authorize',lambda:None)
    monkeypatch.setattr(services,'fixture_accounts',lambda:current)
    monkeypatch.setattr(r.pwd,'getpwall',lambda:[NS(pw_uid=999)] if failure=='occupied_destination' else [])
    operation=Mock(side_effect=AssertionError('unverified mutation attempted'))
    monkeypatch.setattr(r.subprocess,'run',operation)
    with pytest.raises(ReviewRefused):f.uid_change(30003,999)
    operation.assert_not_called()


@pytest.mark.skipif(sys.platform!='linux',reason='Missing retained bootstrap credential refusal')
def test_retained_bootstrap_missing_kind_refused(lifecycle_capability):
    f=lifecycle_capability
    with pytest.raises(ReviewRefused):
        f.c.RetainedLifecycleBootstrap(f.plan,f.transport,{'ra':f.passwords['ra']})


@pytest.mark.skipif(sys.platform!='linux',reason='Retained bootstrap live authentication wiring')
def test_retained_bootstrap_live_authentication(lifecycle_capability):
    from deployment.local_demo_policy import fingerprint
    f=lifecycle_capability
    f.cap.verify_started(f.plan,f.ids,confirmation='START OWNED DEMO CONTAINERS '+fingerprint(f.plan))
    assert f.calls==[('authenticated','ra'),('authenticated','voting'),('authenticated','ra'),('authenticated','voting')]
    with pytest.raises(ReviewRefused):f.cap.verify_started(f.plan,dict(f.ids,ra='0'*64),confirmation='START OWNED DEMO CONTAINERS '+fingerprint(f.plan))


@pytest.mark.skipif(sys.platform!='linux',reason='Retained controller profile binding')
def test_retained_bootstrap_rejects_different_controller_profile(lifecycle_capability):
    f=lifecycle_capability
    plan=deepcopy(f.plan);plan['identifiers']['profile']='00000000-0000-0000-0000-000000000001'
    with pytest.raises(ReviewRefused):f.c.RetainedLifecycleBootstrap(plan,f.transport,f.passwords)


@pytest.mark.skipif(sys.platform!='linux',reason='Native diagnostic output failure preservation')
def test_native_output_failure_cannot_replace_primary(monkeypatch):
    from scripts import guarded_release_integration as r
    from unittest.mock import Mock
    primary=ReviewRefused('IDENTITY')
    monkeypatch.setattr('builtins.print',Mock(side_effect=OSError('PRIVATE_OUTPUT_CANARY')))
    def fail():raise primary
    with pytest.raises(ReviewRefused) as error:r.native_step('identity',fail)
    assert error.value is primary and primary.preserve_resources


@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0
    or not os.environ.get('EVOTE_TRANSITION_OLD_SOURCE'),reason='Isolated actual manager fixture construction')
def test_native_setup_uses_actual_generation_manager(lab,materials,monkeypatch):
    # Real plan probes, encryption, enrollment, file modes and descriptor checks.
    # NSS/guest/bootstrap substitutes here are unit dependencies, NOT native CI evidence.
    from scripts import guarded_release_integration as r
    from types import SimpleNamespace as NS
    from pydantic import SecretStr
    from deployment.local_runtime_custody import seal
    import json
    data=lab;runtime=json.loads(data['runtime_path'].read_bytes())
    f=object.__new__(r.NativeIdentityFixture)
    f.root=data['root']/'native-files';f.root.mkdir(mode=0o700)
    binary=data['root']/'binary';binary.mkdir(mode=0o700)
    for name in ('node','signer'):
        path=binary/name;path.write_bytes(Path('/usr/bin/true').read_bytes());path.chmod(0o555)
    f.closure=NS(root=binary);f.python=data['python'];f.old=data['old']
    f.plan=data['plan'];f.password=data['password'];f.accounts={'relay_'+k:v for k,v in runtime['relay_accounts'].items()}
    f.managers=[];f.transport=NS(ids=runtime['containers'])
    accounts=dict(runtime['accounts']);accounts.update(f.accounts)
    monkeypatch.setattr(r.pwd,'getpwnam',lambda name:NS(pw_uid=accounts[name.removeprefix('evote_')][0],
        pw_gid=accounts[name.removeprefix('evote_')][1]))
    data['current_boot']['id']=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    text=Path.read_text
    product=runtime['approval']['product_uuid']
    monkeypatch.setattr(Path,'read_text',lambda path,*a,**k:product
        if str(path)=='/sys/class/dmi/id/product_uuid' else text(path,*a,**k))
    def synthetic_bootstrap(plan,ids,payload,password,**kw):
        copy=deepcopy(payload)
        copy['setup'].update({k:materials['setup'][k] for k in ('ra_bootstrap','voting_bootstrap')})
        return seal(plan,copy,password)
    f.cap=NS(sealed_custody=synthetic_bootstrap)
    f.c={'evidence':data['root']/'evidence','mirror':data['root']/'mirror','payload':materials,'custody_setup':materials['setup'],
        'passwords':{k:SecretStr(materials['setup'][k]) for k in ('ra_migrator_login','voting_migrator_login','ra_service_login')}}
    try:
        manager,name,value=f.setup('real-files')
        descriptor,plan,contract=manager.verify(name,f.python)
        assert manager.active()[0]==name and descriptor['release']==data['old']
        assert plan==data['plan'] and contract['accounts']==runtime['accounts']
        assert contract['registry_directory']==str(manager.registry)
        assert (manager.path(name)/'ready.json').stat().st_mode&0o777==0o600
    finally:
        for manager in f.managers:manager.close()


@pytest.mark.skipif(sys.platform!='linux',reason='Pinned PostgreSQL startup identity readiness')
@pytest.mark.parametrize('failure',['none','wrong_uid','changed_resource'])
def test_native_readiness_does_not_weaken_identity_admission(monkeypatch,failure):
    from scripts import guarded_release_integration as r
    from types import SimpleNamespace as NS
    values={'containers':{'ra':{'pid':123},'voting':{'pid':124}}};calls=[0]
    def boundary(*a,**k):
        calls[0]+=1
        return {'containers':{'ra':{'pid':999},'voting':{'pid':124}}} if failure=='changed_resource' and calls[0]>1 else values
    manager=NS(active=lambda:('generation',{}),boundary=boundary)
    def sample(pid):
        uid=777 if failure=='wrong_uid' else (0 if calls[0]==1 else 999)
        return {'uids':[uid]*4}
    monkeypatch.setattr(r.transition,'process_identity',sample)
    checked=[]
    monkeypatch.setattr(r.transition,'database_identity',lambda b,**k:checked.append(b))
    monkeypatch.setattr(r.time,'sleep',lambda _:None)
    if failure=='none':
        r.wait_native_postgres_identity(manager,Path(sys.executable));assert calls[0]==2 and checked==[values]
    else:
        with pytest.raises(ReviewRefused):r.wait_native_postgres_identity(manager,Path(sys.executable))
        assert not checked


@pytest.mark.skipif(sys.platform!='linux',reason='Actual native fixture lifecycle dispatch')
@pytest.mark.parametrize('action',['run','start-containers','stop-containers'])
def test_native_lifecycle_requires_observed_postcondition(monkeypatch,action):
    from scripts import guarded_release_integration as r
    from types import SimpleNamespace as NS
    from unittest.mock import Mock
    f=object.__new__(r.NativeIdentityFixture);f.python=object();f.password=object()
    boundary=Mock(return_value={})
    f.manager=NS(active=lambda:('selected',{}),boundary=boundary)
    launch=Mock();ready=Mock()
    monkeypatch.setattr(r,'managed_fixture_lifecycle',launch)
    monkeypatch.setattr(r,'wait_native_postgres_identity',ready)
    f.lifecycle(action,refusal=action=='run')
    launch.assert_called_once_with(f.manager,f.python,action,f.password,refusal=action=='run')
    if action=='start-containers':ready.assert_called_once_with(f.manager,f.python)
    else:ready.assert_not_called()
    if action=='stop-containers':boundary.assert_called_once_with('selected',f.python,live=False)
    else:boundary.assert_not_called()


@pytest.mark.skipif(sys.platform!='linux',reason='Exact runtime isolation refusal attribution')
@pytest.mark.parametrize('guard_reached',[False,True])
def test_native_refusal_requires_actual_isolation_collision(monkeypatch,guard_reached):
    from scripts import guarded_release_integration as r
    from deployment.local_demo_policy import new_plan
    from contextlib import contextmanager
    from pydantic import SecretStr
    plan=new_plan()
    monkeypatch.setattr(r.transition,'identity_accounts',lambda _:({'voting':[999,988]},[],[]))
    monkeypatch.setattr(r.transition,'database_identity',lambda *a,**k:({999},{999},[]))
    class Manager:
        def active(self):return 'fixture',{}
        def verify(self,*a):return {},plan,{}
        @contextmanager
        def locked(self,**kw):yield 123
        def launch(self,python,fd,action):
            if guard_reached:r.transition.runtime_isolation({}, {},live=True)
            raise ReviewRefused('OWNERSHIP')
    if guard_reached:r.managed_fixture_lifecycle(Manager(),Path(sys.executable),'run',SecretStr('unused-fixture-passphrase'),refusal=True)
    else:
        with pytest.raises(ReviewRefused):
            r.managed_fixture_lifecycle(Manager(),Path(sys.executable),'run',SecretStr('unused-fixture-passphrase'),refusal=True)
