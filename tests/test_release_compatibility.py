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
    '.github/workflows/guarded-local-runtime.yml'}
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
    assert len(REVIEWED)==13 and len(ADDITIONAL)==6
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
def test_permitted_path_does_not_approve_unreviewed_content():
    root=Path(os.environ['EVOTE_TRANSITION_NEW_SOURCE'])
    release=t.identity(root,'a'*40)
    forged=deepcopy(release); forged['files']['scripts/guarded_release_integration.py']='0'*64
    # Reject before any selected-release code runs, despite allowed path.
    with pytest.raises(ReviewRefused): t.probe(forged,Path(sys.executable),'build',identifiers={})


def test_previous_18_and_checkout_contract(manifests):
    old,_,final=manifests
    previous=deepcopy(final)
    name='.github/workflows/guarded-local-runtime.yml'
    previous['files'][name]=old['files'][name]
    t.release_changes(old,previous)
    assert len(t.SOURCE_CHANGES)==19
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
    manager=object.__new__(t.Generations);manager.root=tmp_path;(tmp_path/'nonempty').write_text('synthetic')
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
