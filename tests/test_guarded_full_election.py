"""Offline composition regressions. Not native Linux, Docker or PostgreSQL proof."""
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
import socket
import secrets
from types import SimpleNamespace
import threading
from unittest.mock import Mock

import pytest
from psycopg import Connection as DriverConnection, Transaction, pq
import yaml

from deployment import local_demo_policy as policy
from deployment.local_runtime_processes import Supervisor
from deployment.local_runtime_custody import _materials, service_package
from deployment.local_runtime_apps import validate_package, key_ids
from pydantic import SecretStr
from scripts import guarded_full_election_e2e as gate, guarded_election_services as services
from tests.test_guarded_local_runtime_relay import endpoint
from tests.test_voting_tally_e2e_safety import aggregate

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('frontend,premature,code,accepted',[
    (True,False,143,True),(True,True,143,False),(False,False,143,False),
    (True,False,7,False),(True,False,0,True),(True,False,-15,True)])
def test_public_shutdown_vite_signal_contract(monkeypatch,frontend,premature,code,accepted):
    from unittest.mock import MagicMock
    import sys
    app=object.__new__(services.Applications)
    app.plan={'identifiers':{'profile':'test'}};app.record=Mock()
    ref=SimpleNamespace(uid=123,profile='test',service='web_a')
    process=MagicMock(pid=321)
    process.returncode=code if premature else None
    process.poll.side_effect=lambda:process.returncode
    def wait(**_):process.returncode=code;return code
    process.wait.side_effect=wait
    monkeypatch.setitem(sys.modules,'pwd',SimpleNamespace(getpwnam=lambda _:SimpleNamespace(pw_uid=123,pw_gid=124,pw_dir='/public')))
    monkeypatch.setattr(services,'authorize',lambda:None)
    monkeypatch.setattr(services,'observe',lambda *_:ref)
    monkeypatch.setattr(services.subprocess,'Popen',lambda *a,**k:process)
    monkeypatch.setattr(services.os,'pidfd_open',lambda _:99,raising=False)
    close=Mock();send=Mock()
    monkeypatch.setattr(services.os,'close',close)
    monkeypatch.setattr(services.signal,'pidfd_send_signal',send,raising=False)
    command=[str(ROOT/'node.exe'),str(ROOT/('frontend/node_modules/vite/bin/vite.js' if frontend else 'frontend/tests/real-voting-tally.mjs'))]
    def run():
        with app.public_child(command,cwd=ROOT/'frontend'):
            if premature:process.returncode=code
    # It must be alive at registration; premature exit occurs inside the context.
    process.returncode=None
    if accepted:run()
    else:
        with pytest.raises(services.LifecycleFailure):run()
    if premature:send.assert_not_called()
    else:send.assert_called_once_with(99,services.signal.SIGTERM)
    close.assert_called_once_with(99)


def test_nested_teardown_diagnostics_are_bounded_and_redacted(capsys):
    primary=RuntimeError('PRIVATE_PRIMARY')
    nested=services.teardown_failure(KeyError('PRIVATE_KEY'),'admin','reader_completion')
    primary.cleanup_failures=(services.LifecycleFailure([nested]),)
    nested.cleanup_failures=(primary,)
    gate.teardown_diagnostics(primary)
    output=capsys.readouterr().out
    assert 'teardown_slot=admin operation=reader_completion relation=failures' in output
    assert 'PRIVATE' not in output and output.count('teardown_slot=')==1


@pytest.mark.parametrize('stage',['election_detail','bundle_extract','bundle_verify',
    'ra_election_binding','service_tally','tally_authentication','tally_authorization',
    'ra_configuration','service_ra_a','voter_authentication'])
def test_post_finalize_failure_retains_operation_and_redacts_cleanup(monkeypatch,capsys,stage):
    primary=KeyError('PRIVATE_TOKEN_BODY_SQL')
    primary.binding_check='eligibility_a'
    primary.cleanup_failures=(RuntimeError('PRIVATE_CLEANUP_KEY'),)
    monkeypatch.setattr('sys.argv',['gate','--node','unused','--signer','unused'])
    monkeypatch.setattr(gate,'authorize',lambda:None)
    def run(*args,election_journey,**kwargs):
        election_journey()
    def election(node,signer,state):
        with gate.operation(state,stage):raise primary
    monkeypatch.setattr(gate.guarded,'run',run)
    monkeypatch.setattr(gate,'election',election)
    assert gate.main()==1
    output=capsys.readouterr().out
    assert 'stage='+stage+' category=unexpected_error' in output
    assert 'exception_kind=key_error' in output and 'cleanup_failure=true' in output
    assert 'binding_check=eligibility_a' in output
    assert 'PRIVATE' not in output and 'PASS' not in output


def test_operation_only_marks_success_after_completion(capsys):
    state=['admin_finalize']
    with gate.operation(state,'bundle_verify'):
        assert state==['bundle_verify']
        assert capsys.readouterr().out==''
    assert 'checkpoint=bundle_verify' in capsys.readouterr().out
    with pytest.raises(policy.ReviewRefused):
        with gate.operation(state,'PRIVATE_INVALID'):pytest.fail('invalid stage accepted')
    class PrivateError(KeyError):pass
    assert gate.exception_kind(PrivateError('PRIVATE'))=='other'


def test_local_refusal_precedes_keys_processes_and_database(monkeypatch,capsys):
    monkeypatch.setattr('sys.argv',['gate','--node','unused','--signer','unused'])
    monkeypatch.delenv('GITHUB_ACTIONS',raising=False)
    run = Mock(); monkeypatch.setattr(gate.guarded,'run',run)
    assert gate.main() == 1
    run.assert_not_called()
    assert 'FAIL' in capsys.readouterr().out


def test_closure_selects_bound_inputs_and_only_tracked_public_modules():
    names = ['backend/admin/service.py','scripts/guarded_full_election_e2e.py',
        'crypto_interop/gate.py','.env','private.pem','custody.enc','docs/private-review.md',
        'frontend/node_modules/private.js','configuration/local.json','logs/private.log']
    actual = services.public_sources(names)
    assert ROOT/'crypto_interop/gate.py' in actual
    assert {ROOT/p for p in policy.SOURCE_FILES} <= actual
    assert all(ROOT/p not in actual for p in names[3:])


@pytest.mark.parametrize('path',['../private.py','backend/../../private.py','/etc/private.py','C:/private.py'])
def test_closure_rejects_escaping_source_paths(path):
    with pytest.raises(policy.ReviewRefused): services.public_sources([path])


def test_publication_keeps_all_reviewed_security_assertions():
    assert gate.Publication.finish is gate.full.Publication.finish
    assert gate.Publication.acl is gate.full.Publication.acl
    assert gate.Publication.independent_checks is gate.full.Publication.independent_checks
    assert gate.Publication.immutability is gate.full.Publication.immutability


@pytest.fixture(scope='module')
def materials():
    return _materials({name:SecretStr(secrets.token_urlsafe(48))
        for name in ('admin','tally','voter_a','voter_b')})


@pytest.mark.parametrize('service',list(services.SLOTS.values()))
def test_packages_keep_role_keys_credentials_and_recovery_separate(materials,service):
    package = service_package(materials,service)
    validate_package(service,package)
    spec = policy.SERVICES[service]
    assert set(package['passwords']) == set(spec['roles'])
    assert set(package['keys']) == set(spec['keys'])-{'ra_recovery'}
    assert ('recovery' in package) == service.startswith('ra_')
    assert 'setup' not in package
    for name in ('ra_migrator_login','voting_migrator_login','postgres'):
        assert name not in package['passwords']


@pytest.mark.parametrize('service',['voting','board','admin','tally','publisher'])
def test_cross_role_private_material_is_refused(materials,service):
    package = deepcopy(service_package(materials,service))
    package['keys']['ra_signing'] = materials['keys']['ra_signing']
    with pytest.raises(policy.ReviewRefused): validate_package(service,package)


@pytest.mark.parametrize('field',['setup','dsn','password','test_principal','node','environment'])
def test_private_configuration_rejects_extra_capabilities_before_spawn(materials,field):
    config = dict(service='board',plan=policy.new_plan(),package=service_package(materials,'board'))
    assert services.launch_configuration('board',config) == 'board'
    config[field] = 'SECRET_CANARY'
    with pytest.raises(policy.ReviewRefused) as caught: services.launch_configuration('board',config)
    assert 'SECRET_CANARY' not in str(caught.value)


def test_unenrolled_admin_override_is_only_available_to_fixed_negative_slot(materials):
    from uuid import uuid4
    config = dict(service='admin',plan=policy.new_plan(),package=service_package(materials,'admin'),test_principal=str(uuid4()))
    assert services.launch_configuration('admin_outsider',config) == 'admin'
    with pytest.raises(policy.ReviewRefused): services.launch_configuration('admin',config)
    config['test_principal'] = config['plan']['identifiers']['admin']
    with pytest.raises(policy.ReviewRefused): services.launch_configuration('admin_outsider',config)


@pytest.mark.parametrize('changed',[False,True])
def test_service_stop_uses_stable_identity_and_pidfd_in_reverse_order(monkeypatch,changed):
    from deployment.local_demo_lifecycle import ProcessRef
    from uuid import uuid4
    monkeypatch.setattr(services,'authorize',lambda:None)
    refs = [ProcessRef(str(uuid4()),name,str(uuid4()),10+i,20+i,100+i) for i,name in enumerate(('admin','voting'))]
    processes = [Mock(stdout=Mock()) for _ in refs]
    for process in processes:
        process.poll.side_effect = lambda process=process: process.returncode
        process.returncode = None
        def wait(timeout,process=process): process.returncode=0; return 0
        process.wait.side_effect = wait
    app = object.__new__(services.Applications)
    app.children = {ref.service:(p,50+i,ref) for i,(p,ref) in enumerate(zip(processes,refs))}
    import queue
    app.responses = {ref.service:responses_fixture() for ref in refs}
    for response in app.responses.values():
        response.put(b'STOPPING\n'); response.put(b'STOPPED\n'); response.put(b'')
    app.closed,app.close_failure = False,None
    app.ready_slots=set(app.children)
    app.record, app.registry = Mock(), Mock()
    monkeypatch.setattr(services,'observe',lambda _profile,name,_pid:None if changed else next(r for r in refs if r.service == name))
    send = Mock(); monkeypatch.setattr(services.signal,'pidfd_send_signal',send,raising=False)
    close = Mock(); monkeypatch.setattr(services.os,'close',close)
    if changed:
        with pytest.raises(policy.ReviewRefused): app.close()
        send.assert_not_called(); close.assert_not_called()
        assert len(app.children) == 2
    else:
        app.close()
        assert [call.args[0] for call in send.call_args_list] == [51,50]
        assert [call.args[0] for call in close.call_args_list] == [51,50]
        assert app.children == {}


def test_snapshot_tree_refuses_symlink_before_copy_or_directory_creation():
    closure = object.__new__(services.ExecutionClosure)
    closure.directory,closure.copy = Mock(),Mock()
    source = Mock(); source.is_symlink.return_value = True
    with pytest.raises(policy.ReviewRefused): closure.tree(source,Path('unused'),exclude=set())
    closure.directory.assert_not_called(); closure.copy.assert_not_called()


@pytest.mark.parametrize('service,kind,allowed',[
    ('admin','ra',True),('admin','voting',True),('tally','ra',False),
    ('publisher','ra',False),('board','ra',False),('voting','ra',False),
    ('ra_a','voting',False),('ra_b','ra',True)])
def test_private_boundary_channel_enforces_service_database_scope(service,kind,allowed):
    # Real local socket protocol, simulated ownership collector; no SQL or Docker.
    parent,child = socket.socketpair(); child.settimeout(2)
    verified = Mock(); controller = SimpleNamespace(containers=SimpleNamespace(verify=verified))
    thread = threading.Thread(target=Supervisor._broker,args=(controller,parent,service))
    thread.start()
    try:
        child.sendall((kind+'\n').encode())
        assert child.recv(3) == (b'OK\n' if allowed else b'')
        if allowed: verified.assert_called_once_with(kind)
        else: verified.assert_not_called()
    finally: child.close(); thread.join(timeout=2)
    assert not thread.is_alive()


def test_profile_key_id_is_checked_exactly_without_changing_legacy_default():
    _,election,candidates,result,pin = aggregate()
    expected = key_ids(policy.new_plan())['evidence']
    result['signing_key_id'] = expected
    gate.journey.verify_report(result,election,'a'*64,candidates,pin,signing_key_id=expected)
    for wrong in ('combined-test-snapshot','other-key'):
        with pytest.raises(AssertionError):
            gate.journey.verify_report(result,election,'a'*64,candidates,pin,signing_key_id=wrong)
    with pytest.raises(AssertionError): gate.journey.verify_report(result,election,'a'*64,candidates,pin)


def transport_model(mode='valid'):
    children = {kind:SimpleNamespace(endpoint=endpoint(kind)) for kind in ('ra','voting')}
    original = {kind:child.endpoint for kind,child in children.items()}
    def verify(kind):
        if mode == 'unexpected_error': raise RuntimeError('SECRET_CANARY')
        if children[kind].endpoint != original[kind] and mode != 'accept':
            error = policy.ReviewRefused('IDENTITY'); error.container_predicate = 'relay_endpoint_changed'; raise error
    restarted = []
    def restart(kind): restarted.append(kind); assert children[kind].endpoint == original[kind]
    transport = SimpleNamespace(children=children,verify=verify,restart=restart)
    @contextmanager
    def factory(kind):
        verify(kind); yield object()
    factories = {role:(lambda kind=kind:factory(kind)) for kind,role in [('ra','ra_auth_login'),('voting','voting_ballot_login')]}
    return transport,factories,restarted,original


def test_stale_container_and_network_records_require_fencing_and_fresh_restart():
    transport,factories,restarted,original = transport_model()
    gate.transport_denials(transport,factories)
    assert restarted == ['ra','ra','voting','voting']
    assert {kind:c.endpoint for kind,c in transport.children.items()} == original


@pytest.mark.parametrize('mode',['accept','unexpected_error'])
def test_transport_negative_test_rejects_success_or_unrelated_failure(mode):
    transport,factories,_,original = transport_model(mode)
    with pytest.raises((AssertionError,RuntimeError)): gate.transport_denials(transport,factories)
    assert {kind:c.endpoint for kind,c in transport.children.items()} == original


@pytest.mark.parametrize('refused',[False,True])
def test_reverse_shutdown_preserves_resources_on_ownership_refusal(monkeypatch,tmp_path,refused):
    events = []
    closure = SimpleNamespace(close=lambda:events.append('source'))
    private = SimpleNamespace(name=str(tmp_path),cleanup=lambda:events.append('private'),
        _finalizer=SimpleNamespace(detach=lambda:events.append('preserve')))
    def stop():
        events.append('applications')
        if refused: raise policy.ReviewRefused('OWNERSHIP')
    apps = SimpleNamespace(close=stop)
    monkeypatch.setattr(gate,'ExecutionClosure',lambda *_:closure)
    monkeypatch.setattr(gate.tempfile,'TemporaryDirectory',lambda **_:private)
    monkeypatch.setattr(gate,'Applications',lambda *_:apps)
    if refused:
        with pytest.raises(policy.ReviewRefused) as caught:
            with gate.application_resources(None,None,None): pass
        assert caught.value.preserve_resources is True
        assert events == ['applications','preserve']
    else:
        with gate.application_resources(None,None,None): pass
        assert events == ['applications','private','source']


def test_new_workflow_is_hosted_scoped_and_keeps_all_regressions():
    value = yaml.safe_load((ROOT/'.github/workflows/guarded-full-election-e2e.yml').read_text())
    assert set(value['on']) == {'push','workflow_dispatch'}
    assert value['on']['push']['branches'] == ['feat/guarded-local-runtime']
    assert value['permissions'] == {'contents':'read'}
    job = value['jobs']['guarded-full-election-e2e']
    assert job['runs-on'] == 'ubuntu-24.04'
    scripts = '\n'.join(s.get('run','') for s in job['steps'])
    for entry in ('pytest tests/ crypto_interop/','go test -count=1 ./...',
        'crypto_interop/gate.py','pending_state.test.js','frontend test','frontend run build',
        'test:browser','test:voting-browser','test:admin-browser','test:tally-browser','test:board-browser',
        'scripts/guarded_full_election_e2e.py','git diff --check'):
        assert entry in scripts
    assert '--publish' not in scripts and 'secrets.' not in str(value) and 'upload-artifact' not in str(value)
    assert not any(s.get('continue-on-error') for s in job['steps'])


def test_worker_and_legacy_workflows_are_unchanged_and_no_new_sql():
    source = (ROOT/'scripts/guarded_full_election_e2e.py').read_text()
    assert 'journey.browser(' in source and 'publication.finish(' in source
    assert 'create_election(' in source and 'mirror_evidence(' in source
    assert 'INSERT INTO voting.accepted_ballots' not in source
    assert 'GRANT ' not in source and 'CREATE FUNCTION' not in source
    assert 'verify_vm =' not in source and 'ephemeral_postgres(' not in source


def lifecycle_fixture(monkeypatch, codes=(None,)):
    """Deterministic owned-child model, never a real pidfd or Linux proof."""
    import queue
    from deployment.local_demo_lifecycle import ProcessRef
    from uuid import uuid4
    monkeypatch.setattr(services,'authorize',lambda:None)
    app = object.__new__(services.Applications)
    app.children,app.responses = {},{}
    app.closed,app.close_failure = False,None
    app.ready_slots=set()
    app.record,app.registry = Mock(),Mock()
    refs,processes = [],[]
    for i,code in enumerate(codes):
        name = ('admin','voting','tally')[i]
        ref = ProcessRef(str(uuid4()),name,str(uuid4()),100+i,200+i,300+i)
        process = Mock(stdout=Mock(),stdin=Mock()); process.returncode=code
        process.poll.side_effect = lambda process=process:process.returncode
        def wait(timeout,process=process): process.returncode=0; return 0
        process.wait.side_effect = wait
        app.children[name] = process,900+i,ref
        app.ready_slots.add(name)
        response=responses_fixture();response.put(b'STOPPING\n');response.put(b'STOPPED\n'); response.put(b'')
        app.responses[name]=response
        refs.append(ref);processes.append(process)
    monkeypatch.setattr(services,'observe',lambda _profile,name,_pid:next(r for r in refs if r.service==name))
    send,close=Mock(),Mock()
    monkeypatch.setattr(services.signal,'pidfd_send_signal',send,raising=False)
    monkeypatch.setattr(services.os,'close',close)
    return app,processes,send,close


@pytest.mark.parametrize('code',[0,7,-15])
def test_premature_exit_never_records_success_and_repeat_close_retains_failure(monkeypatch,code):
    app,processes,send,close=lifecycle_fixture(monkeypatch,(code,))
    with pytest.raises(services.LifecycleFailure) as caught: app.close()
    send.assert_not_called();processes[0].wait.assert_not_called()
    app.record.assert_called_once_with('failed',app.record.call_args.args[1])
    close.assert_called_once_with(900)
    assert app.children=={} and not caught.value.preserve_resources
    with pytest.raises(services.LifecycleFailure) as repeated:app.close()
    assert repeated.value is caught.value


def test_controller_handshake_then_signal_then_clean_exit(monkeypatch):
    app,processes,send,close=lifecycle_fixture(monkeypatch)
    app.close();app.close()
    processes[0].stdin.write.assert_called_once_with(b'STOP\n')
    send.assert_called_once_with(900,services.signal.SIGTERM)
    processes[0].wait.assert_called_once_with(timeout=25)
    assert app.record.call_args.args[0]=='stopped' and app.children=={}
    close.assert_called_once_with(900)


@pytest.mark.parametrize('moment',['observation','request','acknowledgment','signal'])
def test_exit_races_cannot_be_retroactively_authorized(monkeypatch,moment):
    app,processes,send,_=lifecycle_fixture(monkeypatch)
    process=processes[0]
    if moment=='observation':
        original=services.observe
        def observe(*args):process.returncode=0;return original(*args)
        monkeypatch.setattr(services,'observe',observe)
    elif moment=='request':
        def write(_):process.returncode=0;raise BrokenPipeError('SECRET_CANARY')
        process.stdin.write.side_effect=write
    elif moment=='acknowledgment':
        response=responses_fixture();response.get=Mock();response.get.side_effect=lambda **_:setattr(process,'returncode',0) or b'STOPPING\n'
        app.responses['admin']=response
    else:
        def signal(*_):process.returncode=0;raise ProcessLookupError('SECRET_CANARY')
        send.side_effect=signal
    with pytest.raises(services.LifecycleFailure) as caught:app.close()
    assert 'SECRET_CANARY' not in str(caught.value)
    assert all(c.args[0]!='stopped' for c in app.record.call_args_list)
    if moment!='signal':send.assert_not_called()


@pytest.mark.parametrize('frame',[b'',b'READY\n',b'STOPPING\nSECRET_CANARY'])
def test_invalid_shutdown_ack_preserves_live_owned_child(monkeypatch,frame):
    app,_,send,close=lifecycle_fixture(monkeypatch)
    response=responses_fixture();response.get=Mock();response.get.return_value=frame;app.responses['admin']=response
    with pytest.raises(services.LifecycleFailure) as caught:app.close()
    assert caught.value.preserve_resources and len(app.children)==1
    send.assert_not_called();close.assert_not_called()


@pytest.mark.parametrize('mode',['timeout','nonzero','missing_completion'])
def test_shutdown_failure_stays_fatal_and_live_resources_are_preserved(monkeypatch,mode):
    import subprocess,queue
    app,processes,_,close=lifecycle_fixture(monkeypatch)
    process=processes[0]
    if mode=='timeout':process.wait.side_effect=subprocess.TimeoutExpired('public-worker',25)
    elif mode=='nonzero':
        def wait(**_):process.returncode=7;return 7
        process.wait.side_effect=wait
    else:
        response=responses_fixture();response.get=Mock();response.get.side_effect=[b'STOPPING\n',queue.Empty()];app.responses['admin']=response
    with pytest.raises(services.LifecycleFailure) as caught:app.close()
    assert caught.value.preserve_resources == (mode=='timeout')
    if mode=='timeout':close.assert_not_called();assert app.children
    else:close.assert_called_once_with(900);assert app.children=={}
    assert all(c.args[0]!='stopped' for c in app.record.call_args_list)


def test_one_crashed_child_does_not_prevent_reverse_cleanup_of_other_children(monkeypatch):
    app,processes,send,close=lifecycle_fixture(monkeypatch,(None,7,None))
    with pytest.raises(services.LifecycleFailure):app.close()
    assert [c.args[0] for c in send.call_args_list]==[902,900]
    assert [c.args[0] for c in close.call_args_list]==[902,901,900]
    assert [c.args[0] for c in app.record.call_args_list]==['stopped','failed','stopped']
    assert app.children=={}


def test_cleanup_error_after_crash_keeps_both_failures_and_ownership(monkeypatch):
    app,_,send,close=lifecycle_fixture(monkeypatch,(7,))
    cleanup=OSError('SECRET_CANARY');close.side_effect=cleanup
    with pytest.raises(services.LifecycleFailure) as caught:app.close()
    assert len(caught.value.failures)==2 and caught.value.failures[1] is cleanup
    assert caught.value.preserve_resources and app.children
    send.assert_not_called()


def test_partial_startup_without_ready_still_requires_authenticated_shutdown(monkeypatch):
    app,_,send,_=lifecycle_fixture(monkeypatch)
    # A late READY must be consumed only for a child whose startup did not
    # consume it. It is never itself a shutdown acknowledgment.
    app.ready_slots.clear()
    app.responses['admin'].queue.appendleft(b'READY\n')
    app.close()
    send.assert_called_once();assert app.children=={}


def test_primary_failure_and_cleanup_failure_both_survive_coordinator(monkeypatch,tmp_path):
    primary=RuntimeError('PRIVATE_PRIMARY');cleanup=services.LifecycleFailure([OSError('PRIVATE_CLEANUP')])
    closure=Mock();private=SimpleNamespace(name=str(tmp_path),cleanup=Mock(),_finalizer=Mock())
    apps=Mock();apps.close.side_effect=cleanup
    monkeypatch.setattr(gate,'ExecutionClosure',lambda *_:closure)
    monkeypatch.setattr(gate.tempfile,'TemporaryDirectory',lambda **_:private)
    monkeypatch.setattr(gate,'Applications',lambda *_:apps)
    with pytest.raises(RuntimeError) as caught:
        with gate.application_resources(None,None,None):raise primary
    assert caught.value is primary and primary.cleanup_failures==(cleanup,)
    private.cleanup.assert_called_once();closure.close.assert_called_once()
    diagnostic=gate.full.failure('acl',primary)
    assert 'PRIVATE_PRIMARY' not in diagnostic and 'PRIVATE_CLEANUP' not in diagnostic


def test_unexpected_exit_propagates_to_nonzero_sanitized_ci_result(monkeypatch,capsys):
    error=services.LifecycleFailure([RuntimeError('PRIVATE_PRIMARY'),OSError('PRIVATE_CLEANUP')])
    monkeypatch.setattr('sys.argv',['gate','--node','unused','--signer','unused'])
    monkeypatch.setattr(gate,'authorize',lambda:None)
    monkeypatch.setattr(gate.guarded,'run',Mock(side_effect=error))
    assert gate.main()==1
    output=capsys.readouterr().out
    assert 'FAIL' in output and 'multiple_failures=true' in output
    assert 'PRIVATE_' not in output and 'checkpoint=complete' not in output


def responses_fixture():
    import queue
    response = queue.Queue()
    response.request = lambda phase, action: action()
    response.reader = Mock()
    response.reader.is_alive.return_value = False
    return response


@pytest.mark.parametrize('ack,completion,suffix', [
    (b'STOPPING\n',b'STOPPED\n',suffix) for suffix in
    (b'',b'STOPPED\n',b'OTHER\n',b'\n',b'x',b'STOP',b'\xff',b'x'*4096)
] + [(bad,b'STOPPED\n',b'') for bad in
     (b'',b'STOP',b'\n',b'STOPPING\r\n',b'\xff\n',b'x'*4096,b'READY\n')]
  + [(b'STOPPING\n',bad,b'') for bad in (b'',b'STOPPED',b'STOPPING\n',b'\xff\n')])
def test_actual_reader_and_close_require_exact_eof(monkeypatch,ack,completion,suffix):
    import io
    app,processes,send,close = lifecycle_fixture(monkeypatch)
    process = processes[0]
    stop,term = threading.Event(),threading.Event()
    class Stream(io.BytesIO):
        def readline(self,limit):
            if self.tell()==6: assert stop.wait(2)
            elif self.tell()==15: assert term.wait(2)
            return super().readline(limit)
    stream = Stream(b'READY\n'+ack+completion+suffix)
    transcript = services.Transcript(stream)
    assert transcript.get(timeout=2)==b'READY\n'
    app.responses['admin']=transcript
    process.stdin.flush.side_effect=stop.set
    send.side_effect=lambda *_:term.set()
    if (ack,completion,suffix)==(b'STOPPING\n',b'STOPPED\n',b''):
        app.close()
        assert app.record.call_args.args[0]=='stopped'
        assert not app.children
    else:
        with pytest.raises(services.LifecycleFailure): app.close()
        assert all(c.args[0]!='stopped' for c in app.record.call_args_list)
        if ack!=b'STOPPING\n':
            send.assert_not_called()
            close.assert_not_called()
        else: close.assert_called_once_with(900)
    transcript.reader.join(2)
    assert not transcript.reader.is_alive()


@pytest.mark.parametrize('mode',['reader_error','no_eof','delayed_completion','duplicate'])
def test_framing_failure_keeps_sibling_cleanup_and_fails_ci(monkeypatch,capsys,mode):
    import queue
    app,_,send,_=lifecycle_fixture(monkeypatch,(None,None))
    response=app.responses['voting']
    error=OSError('SECRET_CANARY')
    frames=[b'STOPPING\n',b'STOPPED\n']
    if mode=='delayed_completion': frames.pop()
    frames.append({'reader_error':error,'duplicate':b'STOPPED\n'}.get(mode,queue.Empty()))
    response.get=Mock(side_effect=frames)
    monkeypatch.setattr('sys.argv',['gate','--node','unused','--signer','unused'])
    monkeypatch.setattr(gate,'authorize',lambda:None)
    monkeypatch.setattr(gate.guarded,'run',lambda *a,**kw:app.close())
    assert gate.main()==1
    output=capsys.readouterr().out
    assert 'FAIL' in output and 'SECRET_CANARY' not in output and 'checkpoint=complete' not in output
    assert [c.args[0] for c in send.call_args_list]==[901,900]
    assert [c.args[0] for c in app.record.call_args_list]==['failed','stopped']
    with pytest.raises(services.LifecycleFailure) as caught: app.close()
    if mode=='reader_error': assert caught.value.failures[0] is error


def test_reader_exception_is_not_eof():
    stream=Mock()
    error=OSError('private')
    stream.readline.side_effect=error
    transcript=services.Transcript(stream)
    with pytest.raises(OSError) as caught: transcript.get(timeout=2)
    assert caught.value is error


def test_blocked_reader_preserves_descriptors_and_primary_failure(monkeypatch):
    import queue
    app,processes,_,close=lifecycle_fixture(monkeypatch)
    response=app.responses['admin']
    response.get=Mock(side_effect=[b'STOPPING\n',b'STOPPED\n',queue.Empty()])
    response.reader.is_alive.return_value=True
    with pytest.raises(services.LifecycleFailure) as caught: app.close()
    assert caught.value.preserve_resources and len(caught.value.failures)==2
    processes[0].stdout.close.assert_not_called()
    close.assert_not_called()
    app.record.assert_not_called()

@pytest.mark.parametrize('scenario,keyset',[(s,s) for s in gate.guard.SCENARIOS]+[('accepted','synthetic-local')])
@pytest.mark.parametrize('bad',[None,'ra_key','tally_key'])
def test_creation_contract(materials,monkeypatch,capsys,scenario,keyset,bad):
    from datetime import datetime,timezone
    from unittest.mock import MagicMock
    from uuid import UUID,uuid4
    from backend.crypto.credential_protocol import canonical_manifest
    from crypto_interop.gate import make_manifest,signed_bundle
    plan=policy.new_plan()
    public=gate.Custody.public_inventory(materials)
    keys=gate.public_keyset(plan,public)['synthetic-local']
    manifest=make_manifest(keys['ra_key'],keys['tally_key'])
    for name in ('ra_key','tally_key'): manifest[name]=deepcopy(keys[name])
    if bad: manifest[bad]['key_id']='different-key'
    bundle=signed_bundle(manifest,gate.private_key(service_package(materials,'admin'),'manifest_signing'))
    pin=gate.b64decode(public['manifest_signing']['pin'],32)
    _,digest=gate.verify_manifest(bundle,pin,manifest['election_id'])
    db=MagicMock()
    db.voting_fixture.return_value.__enter__.return_value.execute.return_value.fetchone.side_effect=[
        (datetime.now(timezone.utc),),(canonical_manifest(manifest),)]
    db.ra_fixture.return_value.__enter__.return_value.execute.return_value.fetchone.return_value=(True,)
    final=[]
    def http(origin,path,status,*,method='GET',data=None,token):
        if path.endswith('/keysets'): return {'keysets':[dict(keyset_id=keyset,ra_key=keys['ra_key'],tally_key=keys['tally_key'])]}
        if path.endswith('/finalize'):
            final.append(data['keyset_id'])
            return dict(bundle=bundle,phase='FROZEN',ra_ready=False,config_hash=digest,revision=5)
        return dict(data or {},election_id=manifest['election_id']) | {'revision':4}
    monkeypatch.setattr(gate.guard,'http',http)
    monkeypatch.setattr(gate.guard,'policy_state',Mock())
    def create():
        return gate.guard.create_election('origin','token',db,uuid4(),uuid4(),scenario,pin,{keyset:keys},['draft'],
            **({'keyset_id':keyset} if keyset!=scenario else {}))
    if bad:
        with pytest.raises(AssertionError,match='Finalized configuration invalid'):create()
    else:
        assert create()[0]==UUID(manifest['election_id'])
        assert capsys.readouterr().out.count('scenario='+scenario)==2
    assert final==[keyset]


@pytest.mark.parametrize('scenario,key',[('synthetic-local','synthetic-local'),('accepted','unknown'),('accepted','')])
def test_bad_creation_inputs_before_io(scenario,key):
    with pytest.raises(AssertionError):
        gate.guard.create_election(None,None,None,None,None,scenario,None,{'synthetic-local':{}},[],keyset_id=key)


@pytest.mark.parametrize('changed',[True,False])
@pytest.mark.parametrize('eligible',[True,False])
def test_binding_checks_eligibility_state_not_change_flag(materials,changed,eligible):
    from unittest.mock import MagicMock
    from uuid import UUID
    from backend.crypto.credential_protocol import canonical_manifest
    from crypto_interop.gate import make_manifest,signed_bundle
    plan=policy.new_plan()
    keys=gate.public_keyset(plan,gate.Custody.public_inventory(materials))['synthetic-local']
    manifest=make_manifest(keys['ra_key'],keys['tally_key'])
    for name in ('ra_key','tally_key'):manifest[name]=deepcopy(keys[name])
    bundle=signed_bundle(manifest,gate.private_key(service_package(materials,'admin'),'manifest_signing'))
    setup=MagicMock()
    conn=setup.return_value.__enter__.return_value
    def execute(sql,params=None):
        if sql.startswith('SET LOCAL ROLE'):return Mock()
        if 'manifest_bytes' in sql:row=(canonical_manifest(manifest),gate.b64decode(bundle['signature'],64))
        elif 'set_voter_eligibility' in sql:row=(changed,)
        else:
            assert 'FROM ra.voter_eligibility' in sql
            row=(eligible,)
        return Mock(fetchone=lambda:row)
    conn.execute.side_effect=execute
    if eligible:
        assert gate.bind_election(plan,materials,bundle,setup)==UUID(manifest['election_id'])
    else:
        with pytest.raises(policy.ReviewRefused):gate.bind_election(plan,materials,bundle,setup)
    assert conn.execute.call_args_list[0].args==('SET LOCAL ROLE ra_owner',)
    setup.return_value.__exit__.assert_called_once()
    if not eligible:
        assert setup.return_value.__exit__.call_args.args[-3] is policy.ReviewRefused


def test_binding_diagnostics_preserve_inner_failure():
    from scripts.local_demo_runtime import binding_check
    primary=policy.ReviewRefused('IDENTITY')
    with pytest.raises(policy.ReviewRefused) as caught:
        with binding_check('commit'):
            with binding_check('eligibility_a'):raise primary
    assert caught.value is primary and primary.binding_check=='eligibility_a'
    assert gate.exception_kind(primary)=='review_refused'


def test_guarded_publisher_still_requires_reconcile():
    from tests.test_guarded_local_runtime import acl_connection
    from deployment.local_runtime_database import check_acl
    role='ra_election_publisher_login'
    conn,answers=acl_connection(role)
    check_acl(conn,role,'ra')
    answers['functions']=[r for r in answers['functions'] if 'reconcile' not in r[0]]
    with pytest.raises(policy.ReviewRefused): check_acl(conn,role,'ra')


def test_real_admin_transitions_with_rollback_and_retry(monkeypatch):
    from backend.admin.service import AdminService
    from backend.admin.store import AdminError
    from uuid import uuid4
    import hashlib
    election,actor=uuid4(),uuid4()
    raw=b'synthetic';digest=hashlib.sha256(raw).digest()
    events=[]
    class Connection:
        closed=broken=False
        info=SimpleNamespace(status=pq.ConnStatus.OK,transaction_status=pq.TransactionStatus.IDLE)
        @contextmanager
        def transaction(self,*,force_rollback):
            assert force_rollback is True
            tx=SimpleNamespace(connection=self,savepoint_name='',status=Transaction.Status.ACTIVE)
            yield tx
            tx.status=Transaction.Status.ROLLED_BACK_EXPLICITLY
            events.append('rollback')
        def execute(self,query,args):
            assert args[0]==election and args[-1]==actor
            result=dict(config_hash=digest.hex())
            if 'ra_admin.prepare(' in query: events.append('prepare')
            else:
                assert 'ra_admin.reconcile(' in query
                events.append('reconcile')
                result.update(enabled=not args[2],closed=args[2])
            return SimpleNamespace(fetchone=lambda:(result,))
    @contextmanager
    def connect():
        events.append('checked')
        yield Connection()
        events.append('exit')
    pub=services.InterruptedPublisher(connect,election,digest,actor)
    with pytest.raises(policy.ReviewRefused):pub.verify_complete()
    with pytest.raises(policy.ReviewRefused):pub.reconcile(election,digest,False,actor)
    with pytest.raises(policy.ReviewRefused):pub.prepare(uuid4(),raw,None,None,None,actor)
    row=dict(election_id=str(election),phase='FROZEN',keyset_id='synthetic-local',config_hash=digest.hex())
    class Operation:
        def read(self):return row
        def mutate(self,action,data):
            events.append(action)
            if action!='ack':row['phase']='CLOSED' if action=='close' else 'OPEN'
            return row
    @contextmanager
    def operation(*args):yield Operation()
    auth=Mock();auth.identity.return_value={'admin_id':str(actor)}
    service=object.__new__(AdminService)
    service.auth,service.voting,service.publisher=auth,SimpleNamespace(operation=operation),pub
    keys=dict(ra_key={'spki':'YQ'},tally_key={},private_key_reference='synthetic')
    service.keysets={'synthetic-local':keys}
    service._bundle=lambda row:(raw,b'sig',keys,digest.hex())
    service.public=lambda row:row
    monkeypatch.setattr('backend.admin.service.token_digest',lambda _:bytes(32))
    for closed in (False,True):
        for first in (True,False):
            events.clear()
            if first:
                with pytest.raises(AdminError) as error:service.transition('test',election,closed)
                assert error.value.status==503
                with pytest.raises(policy.ReviewRefused):pub.verify_complete()
                with pytest.raises(policy.ReviewRefused):pub.reconcile(election,digest,closed,actor)
            else:service.transition('test',election,closed)
            prepare=['checked','prepare','exit']
            assert events==(['close']+prepare if closed else prepare+['open'])+['checked','reconcile']+(
                ['rollback','exit'] if first else ['exit','ack'])
    pub.verify_complete()
    with pytest.raises(policy.ReviewRefused):pub.prepare(election,raw,None,None,None,actor)
    assert auth.identity.call_count==4


def test_sealed_worker_import_dependencies(tmp_path):
    import subprocess,sys
    tracked=subprocess.check_output(['git','ls-files'],cwd=ROOT).decode().splitlines()
    sources=services.public_sources(tracked)
    assert {p.relative_to(ROOT).as_posix() for p in sources if ROOT/'tests' in p.parents}=={
        'tests/__init__.py','tests/voting_helpers.py'}
    for path in sources:
        if path.suffix=='.py':
            target=tmp_path/path.relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(path.read_bytes())
    code="""import sys
sys.path.insert(0,sys.argv[1])
from scripts.guarded_election_services import worker
from scripts.voting_tally_auth import BoundIssuance
from pathlib import Path
import tests.voting_helpers
assert Path(tests.voting_helpers.__file__).is_relative_to(sys.argv[1])"""
    subprocess.run([sys.executable,'-I','-B','-c',code,str(tmp_path)],cwd=tmp_path,check=True,timeout=45)


def test_guarded_transition_order_and_operation_scope():
    import hashlib
    from uuid import uuid4
    from unittest.mock import MagicMock
    actor,election=uuid4(),uuid4()
    conn=MagicMock()
    digest=hashlib.sha256(b'fixture').digest()
    conn.__enter__.return_value.execute.return_value.fetchone.return_value=({'config_hash':digest.hex()},)
    pub=services.InterruptedPublisher(lambda:conn,election,digest,actor)
    pub.prepare(election,b'fixture',None,None,None,actor)
    for args in [(election,digest,True,actor),(uuid4(),digest,False,actor),
                 (election,digest,False,uuid4()),(election,bytes(32),False,actor)]:
        with pytest.raises(policy.ReviewRefused): pub.reconcile(*args)
    assert pub.step==0 and pub.prepared
    conn.__enter__.return_value.transaction.assert_not_called()
    with pytest.raises(policy.ReviewRefused):pub.verify_complete()


def test_guarded_transition_call_sites_match_policy_contract():
    import ast,inspect
    tree=ast.parse(inspect.getsource(gate.election))
    calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)]
    assert not any(n.func.attr=='publisher_denied' for n in calls)
    assert [tuple(ast.literal_eval(v) for v in n.args[2:]) for n in sorted(calls,key=lambda n:n.lineno)
            if n.func.attr=='policy_state']==[('OPEN',False,None),('OPEN',True,True),
                                              ('CLOSED',False,True),('CLOSED',True,False)]


@pytest.mark.parametrize('mode', [
    'silent_loss','failed','committed','with_error','active','unsupported','raw_string',
    'broken','closed','bad_status','unknown','intrans','inerror','preexisting','savepoint',
    'replacement','rpc_error','rollback_error','connection_exit','invalid_reply','unrelated_503',
    'close_loss','retry_invalid',
])
def test_unverified_transition_is_terminal(mode):
    """Real store and driver bad-connection exits; no server or driver socket."""
    import hashlib
    from uuid import uuid4
    from backend.admin.store import AdminError
    election,actor=uuid4(),uuid4()
    raw=b'fixture'
    digest=hashlib.sha256(raw).digest()
    events=[]
    status=Transaction.Status
    class Tx:
        Status=status
        savepoint_name=''
        def __enter__(self):
            self.status=status.ACTIVE
            if mode=='savepoint': self.savepoint_name='nested'
            return self
        def __exit__(self,*args):
            conn=self.connection
            if mode in ('silent_loss','close_loss'):
                conn.closed=True
                self.pgconn=SimpleNamespace(status=pq.ConnStatus.BAD)
                result=Transaction.__exit__(self,*args)
                assert self.status is status.FAILED
                events.append('driver_failed')
                return result
            if mode=='rollback_error':raise OSError('PRIVATE')
            self.status={'failed':status.FAILED,'committed':status.COMMITTED,
                'with_error':status.ROLLED_BACK_WITH_ERROR,'active':status.ACTIVE,
                'unsupported':None,'raw_string':status.ROLLED_BACK_EXPLICITLY.value}.get(
                    mode,status.ROLLED_BACK_EXPLICITLY)
            if mode=='replacement': self.connection=object()
            if mode=='broken': conn.broken=True
            if mode=='closed': conn.closed=True
            if mode=='bad_status':conn.info.status=pq.ConnStatus.BAD
            if mode in ('unknown','intrans','inerror'):
                conn.info.transaction_status=pq.TransactionStatus[mode.upper()]
    class Conn:
        closed=broken=False
        def __init__(self):
            self.info=SimpleNamespace(status=pq.ConnStatus.OK,transaction_status=(
                pq.TransactionStatus.INTRANS if mode=='preexisting' else pq.TransactionStatus.IDLE))
        def __enter__(self):return self
        def __exit__(self,*args):
            if self.closed:
                result=DriverConnection.__exit__(self,*args)
                events.append('driver_closed')
                return result
            if mode=='connection_exit':raise OSError('PRIVATE')
            self.closed=True
        def transaction(self,*,force_rollback):
            assert force_rollback is True
            events.append('transaction')
            tx=Tx();tx.connection=self
            return tx
        def execute(self,query,args):
            events.append('rpc')
            if mode=='rpc_error':raise OSError('PRIVATE')
            if mode=='unrelated_503':raise AdminError(503)
            reply=dict(config_hash=digest.hex(),enabled=not args[2],closed=args[2])
            if mode in ('invalid_reply','retry_invalid'):reply['enabled']=args[2]
            return SimpleNamespace(fetchone=lambda:(reply,))
    pub=services.InterruptedPublisher(Conn,election,digest,actor)
    pub.step=2 if mode=='close_loss' else int(mode=='retry_invalid')
    original=pub.step
    pub.prepared=True
    with pytest.raises((AdminError,policy.ReviewRefused)) as caught:
        pub.reconcile(election,digest,original==2,actor)
    assert 'PRIVATE' not in str(caught.value)
    assert pub.failed and pub.step==original
    if mode in ('silent_loss','close_loss'):
        assert events==['transaction','rpc','driver_failed','driver_closed']
    if mode in ('preexisting','savepoint'):assert 'rpc' not in events
    if mode=='retry_invalid':assert events==['rpc']
    with pytest.raises(policy.ReviewRefused):pub.prepare(election,raw,None,None,None,actor)
    with pytest.raises(policy.ReviewRefused):pub.reconcile(election,digest,original==2,actor)
    with pytest.raises(policy.ReviewRefused):pub.verify_complete()


def test_read_source_allows_only_atime_drift(tmp_path,monkeypatch):
    source=tmp_path/'public.py'
    source.write_bytes(b'public')
    original=Path.lstat
    def observed(path):
        info=original(path)
        if path!=source:return info
        # Simulate the second observation on noatime / Windows volumes too.
        observed.calls+=1
        if observed.calls==1:return info
        return SimpleNamespace(**{k:getattr(info,k) for k in dir(info) if k.startswith('st_') and
            k not in ('st_atime','st_atime_ns')},st_atime=1,st_atime_ns=1000000000)
    observed.calls=0
    monkeypatch.setattr(Path,'lstat',observed)
    assert services.read_source(source)==b'public'
    assert observed.calls>=2  # is_symlink also calls lstat on some platforms


@pytest.mark.parametrize('field',['st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink',
                                  'st_size','st_mtime_ns','st_ctime_ns'])
def test_descriptor_drift_during_read(tmp_path,monkeypatch,field):
    source=tmp_path/'module.py'
    source.write_bytes(b'fixture')
    original=services.os.fstat
    def changed(fd):
        info=original(fd)
        if info.st_ino!=source.stat().st_ino:return info
        changed.calls+=1
        if changed.calls==1:return info
        fields={k:getattr(info,k) for k in dir(info) if k.startswith('st_')}
        fields[field]+=1
        return SimpleNamespace(**fields)
    changed.calls=0
    monkeypatch.setattr(services.os,'fstat',changed)
    with pytest.raises(policy.ReviewRefused):services.read_source(source)
    assert changed.calls==2


def test_real_hard_link_is_refused(tmp_path):
    source=tmp_path/'public'
    source.write_bytes(b'data')
    alias=tmp_path/'alias'
    alias.hardlink_to(source)
    with pytest.raises(policy.ReviewRefused):services.read_source(source)


def test_incomplete_source_read(tmp_path,monkeypatch):
    source=tmp_path/'short'
    source.write_bytes(b'complete')
    original=services.os.fdopen
    def shortened(fd,*args):
        stream=original(fd,*args)
        stream.read=lambda limit:b'short'
        return stream
    monkeypatch.setattr(services.os,'fdopen',shortened)
    with pytest.raises(policy.ReviewRefused):services.read_source(source)


@pytest.mark.skipif(services.sys.platform!='linux',reason='Linux no-follow, fchmod and directory descriptors')
def test_native_closure_copy_verify_and_partial_cleanup(tmp_path,monkeypatch):
    import os,stat
    # The non-root pytest runner owns only this fixture. Production identity
    # and execution-parent checks run separately in the hosted controller.
    source=tmp_path/'public'
    source.write_bytes(b'fixture')
    os.utime(source,(1,2))
    link=tmp_path/'link'
    link.symlink_to(source)
    with pytest.raises(policy.ReviewRefused):services.read_source(link)
    folder=tmp_path/'folder'
    folder.symlink_to(tmp_path,target_is_directory=True)
    with pytest.raises(OSError):services.read_source(folder/'public')
    closure=object.__new__(services.ExecutionClosure)
    closure.parent=SimpleNamespace(path=tmp_path,verify=Mock(),remove=Mock())
    closure.root=tmp_path/'code'
    closure.root.mkdir()
    def owned(path):
        info=path.lstat()
        assert info.st_uid==os.geteuid()
        return info.st_dev,info.st_ino,stat.S_IFMT(info.st_mode)
    monkeypatch.setattr(services,'identity',owned)
    monkeypatch.setattr(services,'authorize',lambda:None)
    closure.records={closure.root:owned(closure.root)}
    closure.digests={};closure.closed=False
    target=closure.root/'worker'
    closure.copy(source,target,executable=True)
    closure.root.chmod(0o555)
    closure.verify()
    target.chmod(0o600);target.write_bytes(b'changed');target.chmod(0o555)
    with pytest.raises(policy.ReviewRefused) as caught:closure.verify()
    assert caught.value.closure_check=='digest'
    closure.root.chmod(0o700)
    def truncate(fd):os.ftruncate(fd,1)
    monkeypatch.setattr(os,'fsync',truncate)
    with pytest.raises(policy.ReviewRefused):closure.copy(source,closure.root/'partial')
    closure.close()
    assert not closure.root.exists() and source.read_bytes()==b'fixture'


@pytest.mark.parametrize('stage',['interpreter','stdlib','dependencies','shared_library','native_signer'])
def test_runtime_staging_diagnostic(stage,tmp_path,monkeypatch,capsys):
    closure=object.__new__(services.ExecutionClosure)
    closure.root=tmp_path
    lib=tmp_path/'lib';lib.mkdir()
    (lib/'libpython.so').write_bytes(b'test')
    monkeypatch.setattr(services.sys,'base_prefix',str(tmp_path))
    monkeypatch.setattr(services.sysconfig,'get_config_var',lambda key:'libpython.so')
    monkeypatch.setattr(services.sysconfig,'get_path',lambda key:str(tmp_path))
    def stage_file(source,target,**kwargs):
        if target.name==dict(interpreter='python3',stdlib='python3.11',dependencies='site',
                             shared_library='libpython.so',native_signer='signer')[stage]:
            raise PermissionError('/private/SECRET_CANARY')
    closure.copy=closure.tree=stage_file
    def run(node,signer,state,*,election_journey):
        election_journey()
    def election(node,signer,state):
        state[0]='execution_closure'
        closure.stage_runtime(signer)
    monkeypatch.setattr(gate,'authorize',lambda:None)
    monkeypatch.setattr(gate.guarded,'run',run)
    monkeypatch.setattr(gate,'election',election)
    monkeypatch.setattr('sys.argv',['gate','--node','unused','--signer','unused'])
    assert gate.main()==1
    output=capsys.readouterr().out
    assert 'predicate='+stage in output and 'stage=execution_closure' in output
    assert 'SECRET_CANARY' not in output and '/private' not in output


@pytest.mark.parametrize('result,code',[(3,'service_access'),(1,'runtime_imports'),(127,'runtime_imports')])
def test_probe_rejects_access_and_import_failures(result,code,tmp_path,monkeypatch):
    closure=object.__new__(services.ExecutionClosure)
    closure.root=tmp_path
    run=Mock(return_value=SimpleNamespace(returncode=result))
    monkeypatch.setattr(services.subprocess,'run',run)
    with pytest.raises(policy.ReviewRefused) as caught:closure.probe(123,456)
    assert caught.value.closure_check==code
    args=run.call_args.kwargs
    assert (args['user'],args['group'],args['extra_groups'])==(123,456,[])
    assert args['stdin']==args['stdout']==args['stderr']==services.subprocess.DEVNULL


def test_real_source_mutation_during_descriptor_read(tmp_path, monkeypatch):
    source=tmp_path/'public'
    source.write_bytes(b'original')
    original=services.os.fdopen
    def mutate(fd,*args):
        stream=original(fd,*args)
        read=stream.read
        def racing_read(limit):
            data=read(limit)
            source.write_bytes(b'changed size')
            return data
        stream.read=racing_read
        return stream
    monkeypatch.setattr(services.os,'fdopen',mutate)
    with pytest.raises(policy.ReviewRefused):services.read_source(source)


def test_account_failure_diagnostic_is_bounded(monkeypatch,capsys):
    def run(node,signer,state,*,election_journey):election_journey()
    def election(node,signer,state):
        state[0]='execution_closure'
        with services.closure_check('private_journal'), services.closure_check('accounts'):
            raise KeyError('SECRET_CANARY')
    monkeypatch.setattr(gate,'authorize',lambda:None)
    monkeypatch.setattr(gate.guarded,'run',run)
    monkeypatch.setattr(gate,'election',election)
    monkeypatch.setattr('sys.argv',['gate','--node','unused','--signer','unused'])
    assert gate.main()==1
    output=capsys.readouterr().out
    assert 'predicate=accounts' in output and 'SECRET_CANARY' not in output


@pytest.mark.parametrize('uid,mode,ancestor,code',[
    (0,0o40755,False,None),(0,0o40710,False,None),
    (1,0o40755,False,'parent_owner'),(0,0o40775,False,'parent_permissions'),
    (0,0o40757,False,'parent_permissions'),(1,0o40755,True,'unsafe_ancestor'),
    (0,0o41777,True,'unsafe_ancestor'),(0,0o120777,True,'parent_symlink'),
    (0,0o120777,False,'parent_symlink'),(0,0o100755,False,'parent_owner'),
])
def test_execution_directory_policy(uid,mode,ancestor,code):
    info=SimpleNamespace(st_uid=uid,st_mode=mode)
    if code is None:
        services.check_directory(info,ancestor=ancestor)
    else:
        with pytest.raises(policy.ReviewRefused) as caught:
            services.check_directory(info,ancestor=ancestor)
        assert caught.value.closure_check==code


@pytest.mark.parametrize('failure',[None,'noexec','replacement','ancestor','link'])
def test_descriptor_walk_closes_all_handles(monkeypatch,failure):
    from pathlib import PurePosixPath
    from contextlib import ExitStack
    from types import SimpleNamespace as NS
    real=services.os
    info=NS(st_uid=0,st_mode=0o40755,st_dev=1,st_ino=5)
    handles=[]
    def lookup(part,*,dir_fd,follow_symlinks):
        assert not follow_symlinks
        if part=='var' and failure=='ancestor':return NS(st_uid=777,st_mode=0o40755)
        if part=='lib' and failure=='link':return NS(st_uid=0,st_mode=0o120777)
        return info
    def opened(part,flags,*,dir_fd):
        assert flags & 16 and flags & 32
        assert dir_fd==(handles[-1] if handles else None)
        handles.append(len(handles)+10)
        return handles[-1]
    def close(fd):assert handles.pop()==fd
    monkeypatch.setattr(services,'os',NS(O_RDONLY=0,O_DIRECTORY=16,O_NOFOLLOW=32,ST_NOEXEC=8,
        stat=lookup,open=opened,close=close,fstatvfs=lambda fd:NS(f_flag=8 if failure=='noexec' else 0),
        fstat=lambda fd:NS(st_uid=0,st_mode=0o40755,st_dev=1,
                           st_ino=6 if failure=='replacement' and fd==12 else 5)))
    def walk():
        with services.trusted_directory(PurePosixPath('/var/lib')) as (fd,chain):
            assert fd==12 and len(chain)==3
    if failure:
        with pytest.raises(policy.ReviewRefused) as caught:walk()
        assert caught.value.closure_check==dict(noexec='parent_noexec',replacement='parent_identity',
            ancestor='unsafe_ancestor',link='parent_symlink')[failure]
    else:walk()
    assert handles==[]


@pytest.mark.parametrize('mode',['collision','substitution','init_failure','repeat','extra'])
def test_exclusive_parent_cleanup(monkeypatch,mode):
    entries={}
    current=[0]
    @contextmanager
    def walk(path):
        if path==services.EXECUTION_BASE: yield 10,((1,1),)
        else:yield 11,((1,1),(1,entries[path.name]))
    def mkdir(name,permissions,*,dir_fd):
        assert dir_fd==10 and permissions==0o700
        if name in entries: raise FileExistsError()
        current[0]+=1
        entries[name]=current[0]
    def remove(name,*,dir_fd):
        assert dir_fd==10
        if mode=='extra':raise OSError('not empty')
        del entries[name]
    monkeypatch.setattr(services,'authorize',lambda:None)
    monkeypatch.setattr(services,'trusted_directory',walk)
    monkeypatch.setattr(services,'os',SimpleNamespace(mkdir=mkdir,rmdir=remove,
        stat=lambda name,**kw:SimpleNamespace(st_uid=0,st_dev=1,st_ino=entries[name],st_mode=0o40700),
        fstat=lambda fd:SimpleNamespace(st_mode=0o40700),
        listxattr=lambda fd:['system.posix_acl_default'] if mode=='init_failure' else []))
    if mode=='init_failure':
        with pytest.raises(policy.ReviewRefused):services.ExecutionParent()
        assert not entries
        return
    parent=services.ExecutionParent()
    if mode=='collision':
        monkeypatch.setattr(services.secrets,'token_hex',lambda _:parent.name.removeprefix('evote-election-'))
        with pytest.raises(FileExistsError) as caught:services.ExecutionParent()
        assert caught.value.closure_check=='destination_create' and entries[parent.name]==1
    elif mode=='substitution':
        entries[parent.name]=9
        with pytest.raises(policy.ReviewRefused):parent.verify()
        with pytest.raises(policy.ReviewRefused) as caught:parent.remove()
        assert caught.value.closure_check=='parent_cleanup' and entries[parent.name]==9
    elif mode=='extra':
        with pytest.raises(OSError):parent.remove()
        assert entries[parent.name]==1
    else:
        parent.remove()
        second=services.ExecutionParent()
        assert second.path!=parent.path
        with pytest.raises(KeyError):parent.remove()
        second.remove()
        assert not entries


@pytest.mark.parametrize('bad',[None,'unexpected_user','writable','missing','mask'])
def test_traversal_acl_exact_service_set(monkeypatch,bad):
    parent=object.__new__(services.ExecutionParent)
    parent.acl=None;parent.path=Path('fixture');parent.chain=((1,2),)
    parent.verify=Mock()
    accounts={s:(100+i,200+i) for i,s in enumerate(sorted(set(services.SLOTS.values())))}
    @contextmanager
    def walk(path):yield 11,parent.chain
    def run(args,**kwargs):
        assert kwargs['pass_fds']==(11,) and args[-1]=='/proc/self/fd/11'
        if args[0].endswith('setfacl'):
            run.entries=args[2].removeprefix('--set=').split(',')
            assert run.entries[1:-3]==['user:'+str(uid)+':--x' for uid,gid in accounts.values()]
            assert run.entries[-3:]==['group::---','mask::--x','other::---']
            return
        entries=list(run.entries)
        if bad=='unexpected_user':entries.insert(1,'user:999:--x')
        if bad=='writable':entries[-1]='other::rwx'
        if bad=='missing':entries.pop(1)
        if bad=='mask':entries[-2]='mask::r-x'
        return SimpleNamespace(stdout='\n'.join(entries).encode())
    monkeypatch.setattr(services,'trusted_directory',walk)
    monkeypatch.setattr(services.subprocess,'run',run)
    monkeypatch.setattr(services.os,'getxattr',lambda *_:b'fixture',raising=False)
    if bad:
        with pytest.raises(policy.ReviewRefused) as caught:parent.grant_traversal(accounts)
        assert caught.value.closure_check=='parent_acl' and parent.acl is None
    else:
        parent.grant_traversal(accounts)
        assert parent.acl==b'fixture'
        with pytest.raises(policy.ReviewRefused):parent.grant_traversal(accounts)


@pytest.mark.skipif(services.sys.platform!='linux',reason='Linux directory FD and mount semantics')
def test_native_trusted_root_and_unsafe_ancestor(tmp_path):
    import os
    with services.trusted_directory(Path('/')) as (fd,chain):
        assert chain==(services.directory_id(os.fstat(fd)),)
    with pytest.raises(policy.ReviewRefused) as caught:
        with services.trusted_directory(tmp_path):pytest.fail('unsafe temporary ancestor accepted')
    assert caught.value.closure_check=='unsafe_ancestor'
