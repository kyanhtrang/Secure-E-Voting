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
