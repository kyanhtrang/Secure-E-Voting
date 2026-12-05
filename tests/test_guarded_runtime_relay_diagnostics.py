"""Offline CI failure/ownership regressions. Never invoke Docker or PostgreSQL."""
import errno
import io
import json
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from deployment import local_demo_policy as policy, local_runtime_relay as relay
from scripts import guarded_local_runtime_ci as gate
from tests.test_guarded_local_runtime import raw_container_fixture


def tagged(predicate, error=None):
    error = error if error is not None else policy.ReviewRefused('OWNERSHIP')
    error.container_predicate = predicate
    return error


@pytest.fixture
def occupied(monkeypatch):
    listener = Mock(); listener.__enter__ = Mock(return_value=listener); listener.__exit__ = Mock(return_value=False)
    listener.getsockname.return_value = ('127.0.0.1',55433)
    monkeypatch.setattr(gate.socket,'socket',Mock(return_value=listener))
    return listener


def test_previous_probe_masked_an_unexpected_startup_error():
    original = tagged('relay_network',RuntimeError('SECRET_CANARY'))
    # Reproduce only the old diagnostic defect; no infrastructure or live probe.
    with pytest.raises(policy.ReviewRefused) as caught:
        try: raise original
        except Exception as error:
            policy.require(getattr(error,'container_predicate',None) == 'relay_listener', 'OWNERSHIP')
    assert caught.value is not original and not hasattr(caught.value,'container_predicate')
    assert gate.failure(['relay'],caught.value) == 'FAIL guarded_local_runtime stage=relay predicate=unavailable category=assertion_error'


@pytest.mark.parametrize('predicate',['relay_network','relay_endpoint','relay_reachability','relay_worker_binary',
    'relay_source_world_write','relay_identity','relay_startup','relay_cleanup'])
def test_partial_probe_preserves_actual_startup_exception_and_its_predicate(occupied,predicate):
    original = tagged(predicate,RuntimeError('SECRET_CANARY password private key'))
    supervisor = Mock(children={}); supervisor.start_all.side_effect = original
    with pytest.raises(RuntimeError) as caught: gate.verify_partial_startup(supervisor)
    assert caught.value is original
    supervisor.close.assert_called_once_with()
    assert gate.failure(['relay'],caught.value) == f'FAIL guarded_local_runtime stage=relay predicate={predicate} category=assertion_error'
    assert 'SECRET_CANARY' not in gate.failure(['relay'],caught.value)


def test_only_actual_occupied_socket_errno_is_an_expected_denial(occupied):
    supervisor = Mock(children={})
    supervisor.start_all.side_effect = tagged('relay_listener',OSError(errno.EADDRINUSE,'SECRET_CANARY'))
    gate.verify_partial_startup(supervisor)
    occupied.bind.assert_called_once_with(('127.0.0.1',55433)); occupied.listen.assert_called_once_with(1)
    supervisor.close.assert_called_once_with(); occupied.__exit__.assert_called_once()


@pytest.mark.parametrize('error',[OSError(errno.EACCES,'SECRET_CANARY'),policy.ReviewRefused('OWNERSHIP')])
def test_listener_permission_or_ownership_error_cannot_satisfy_occupied_port_probe(occupied,error):
    original = tagged('relay_listener',error)
    supervisor = Mock(children={}); supervisor.start_all.side_effect = original
    with pytest.raises(type(original)) as caught: gate.verify_partial_startup(supervisor)
    assert caught.value is original; supervisor.close.assert_called_once_with()


def test_unannotated_startup_error_gets_fixed_context_without_replacement(occupied):
    original = ValueError('SECRET_CANARY')
    supervisor = Mock(children={}); supervisor.start_all.side_effect = original
    with pytest.raises(ValueError) as caught: gate.verify_partial_startup(supervisor)
    assert caught.value is original and original.container_predicate == 'relay_partial_startup'
    assert 'SECRET_CANARY' not in gate.failure(['relay'],original)


@pytest.mark.parametrize('defect,predicate',[
    ('unexpected_success','relay_partial_expected_denial'),('child_remaining','relay_partial_rollback'),
    ('listener_changed','relay_partial_listener_preserved')])
def test_partial_probe_keeps_all_three_assertions_and_always_closes_supervisor(occupied,defect,predicate):
    supervisor = Mock(children={'ra':object()} if defect == 'child_remaining' else {})
    if defect != 'unexpected_success':
        supervisor.start_all.side_effect = tagged('relay_listener',OSError(errno.EADDRINUSE,'SECRET_CANARY'))
    if defect == 'listener_changed': occupied.getsockname.return_value = ('0.0.0.0',55433)
    with pytest.raises(policy.ReviewRefused) as caught: gate.verify_partial_startup(supervisor)
    assert caught.value.container_predicate == predicate
    supervisor.close.assert_called_once_with()


def test_occupied_fixture_failure_is_identified_and_cannot_launch_a_worker(occupied):
    original = OSError(errno.EADDRINUSE,'SECRET_CANARY'); occupied.bind.side_effect = original
    supervisor = Mock()
    with pytest.raises(OSError) as caught: gate.verify_partial_startup(supervisor)
    assert caught.value is original and original.container_predicate == 'relay_partial_listener'
    supervisor.start_all.assert_not_called(); supervisor.close.assert_called_once_with()


@pytest.fixture
def constructor(monkeypatch,tmp_path):
    """Simulate OS metadata to exercise the real constructor's unchanged guards."""
    plan = policy.new_plan(); accounts = {'ra':(1001,1001),'voting':(1002,1002)}
    entries = {uid:SimpleNamespace(pw_name='evote_relay_'+kind,pw_gid=gid,pw_shell='/usr/sbin/nologin',pw_dir='/nonexistent')
        for kind,(uid,gid) in accounts.items()}
    groups = []
    monkeypatch.setitem(sys.modules,'pwd',SimpleNamespace(getpwuid=lambda uid:entries[uid]))
    monkeypatch.setitem(sys.modules,'grp',SimpleNamespace(getgrall=lambda:groups))
    monkeypatch.setattr(relay,'sys',SimpleNamespace(platform='linux'))
    journal = io.StringIO()
    fake_os = SimpleNamespace(geteuid=Mock(return_value=0),open=Mock(return_value=42),fdopen=Mock(return_value=journal),
        O_WRONLY=1,O_CREAT=64,O_EXCL=128,O_NOFOLLOW=131072)
    monkeypatch.setattr(relay,'os',fake_os)
    target = tmp_path/'journal.jsonl'
    observed = SimpleNamespace(source=SimpleNamespace(st_uid=0,st_gid=0,st_mode=stat.S_IFREG|0o644),
        journal=SimpleNamespace(st_uid=0,st_gid=0,st_mode=stat.S_IFDIR|0o700))
    def metadata(path,**kwargs): return observed.journal if path == target.parent else observed.source
    monkeypatch.setattr(Path,'stat',metadata)
    monkeypatch.setattr(Path,'is_symlink',lambda self:False)
    monkeypatch.setattr(Path,'read_text',lambda self,*args,**kwargs:'00000000-0000-4000-8000-000000000001')
    source = SimpleNamespace(plan=plan,approval=object(),ids={'ra':'a'*64,'voting':'b'*64})
    def build(): return relay.RelaySupervisor(source,accounts,target,Path('/usr/bin/python3'),hosted=True)
    return SimpleNamespace(build=build,entries=entries,groups=groups,os=fake_os,observed=observed,journal=journal,target=target)


def test_legitimate_constructor_metadata_passes_without_relaxing_ownership(constructor):
    supervisor = constructor.build()
    constructor.os.open.assert_called_once_with(constructor.target,1|64|128|131072,0o600)
    assert not supervisor.children and not supervisor.closed
    supervisor.close(); assert supervisor.closed and constructor.journal.closed


@pytest.mark.parametrize('defect,predicate',[
    ('controller','relay_controller'),('account_name','relay_accounts'),('account_group','relay_accounts'),
    ('shell','relay_accounts'),('home','relay_accounts'),('privileged_group','relay_account_groups'),
    ('owner','relay_source_owner'),('world_write','relay_source_world_write'),('group_write','relay_source_group_write'),
    ('journal_owner','relay_journal'),('journal_mode','relay_journal')])
def test_constructor_diagnostics_retain_each_original_security_invariant(constructor,defect,predicate):
    if defect == 'controller': constructor.os.geteuid.return_value = 1000
    elif defect == 'account_name': constructor.entries[1001].pw_name = 'other'
    elif defect == 'account_group': constructor.entries[1001].pw_gid = 1002
    elif defect == 'shell': constructor.entries[1001].pw_shell = '/bin/bash'
    elif defect == 'home': constructor.entries[1001].pw_dir = '/home/operator'
    elif defect == 'privileged_group': constructor.groups.append(SimpleNamespace(gr_name='docker',gr_gid=99,gr_mem=['evote_relay_ra']))
    elif defect == 'owner': constructor.observed.source.st_uid = 1001
    elif defect == 'world_write': constructor.observed.source.st_mode |= 0o002
    elif defect == 'group_write': constructor.observed.source.st_gid = 1001; constructor.observed.source.st_mode |= 0o020
    elif defect == 'journal_owner': constructor.observed.journal.st_uid = 1001
    elif defect == 'journal_mode': constructor.observed.journal.st_mode |= 0o040
    with pytest.raises(policy.ReviewRefused) as caught: constructor.build()
    assert caught.value.container_predicate == predicate
    constructor.os.open.assert_not_called()
    assert gate.failure(['relay'],caught.value) == f'FAIL guarded_local_runtime stage=relay predicate={predicate} category=assertion_error'


def test_cleanup_refusal_remains_a_failure_with_a_precise_predicate():
    supervisor = object.__new__(relay.RelaySupervisor)
    supervisor.children = {'ra':object()}; supervisor.stop_one = Mock(side_effect=RuntimeError('SECRET_CANARY'))
    supervisor.journal = Mock()
    with pytest.raises(policy.ReviewRefused) as caught: supervisor.close()
    assert caught.value.container_predicate == 'relay_cleanup' and supervisor.children
    supervisor.journal.close.assert_not_called()


def test_hosted_guard_failure_is_identified_before_inspecting_a_binary(monkeypatch):
    from scripts import voting_postgres_ci
    original = RuntimeError('SECRET_CANARY')
    monkeypatch.setattr(voting_postgres_ci,'require_ci',Mock(side_effect=original))
    resolve = Mock(); monkeypatch.setattr(Path,'resolve',resolve)
    with pytest.raises(RuntimeError) as caught: relay.RelaySupervisor.hosted(Mock(),{},Mock())
    assert caught.value is original and original.container_predicate == 'relay_hosted_guard'
    resolve.assert_not_called()


def test_missing_worker_binary_error_is_identified_without_changing_it(monkeypatch):
    from scripts import voting_postgres_ci
    monkeypatch.setattr(voting_postgres_ci,'require_ci',Mock())
    original = FileNotFoundError('SECRET_CANARY')
    monkeypatch.setattr(Path,'resolve',Mock(side_effect=original))
    with pytest.raises(FileNotFoundError) as caught: relay.RelaySupervisor.hosted(Mock(),{},Mock())
    assert caught.value is original and original.container_predicate == 'relay_worker_binary'
    assert 'SECRET_CANARY' not in gate.failure(['relay'],original)


@pytest.mark.parametrize('where',['initialization','startup','cleanup'])
def test_coordinator_keeps_relay_owner_and_preserves_failure_after_safe_cleanup(monkeypatch,tmp_path,capsys,where,occupied):
    plan = policy.new_plan(); fixtures = {kind:raw_container_fixture(plan,kind) for kind in ('ra','voting')}
    monkeypatch.setattr(gate.ci,'require_ci',Mock()); monkeypatch.setattr(gate.ci,'verify_dependencies',Mock())
    monkeypatch.setattr(gate,'new_plan',lambda:plan)
    monkeypatch.setattr(gate,'OwnedContainers',Mock(return_value=Mock()))
    monkeypatch.setitem(sys.modules,'pwd',SimpleNamespace(getpwnam=lambda name:SimpleNamespace(pw_uid=1001 if name.endswith('ra') else 1002,pw_gid=1001 if name.endswith('ra') else 1002)))
    monkeypatch.setattr(gate.os,'geteuid',lambda:0,raising=False); monkeypatch.setenv('RUNNER_TEMP',str(tmp_path))
    calls = []
    def docker(*args,**kwargs):
        calls.append(args)
        if args[0] == 'run': return fixtures['ra' if args[args.index('--name')+1].endswith('-ra') else 'voting'][0]['Id']
        if args[0] == 'inspect': return json.dumps([fixtures['ra' if args[1] == 'a'*64 else 'voting'][0]])
        if args[:2] == ('image','inspect'): return json.dumps([fixtures['ra'][1]])
        if args[:2] == ('volume','inspect'): return json.dumps([fixtures['ra' if args[2].endswith('-ra-data') else 'voting'][2]])
        if args[:2] == ('network','inspect'): return json.dumps([dict(fixtures['ra'][3],Containers={})])
        return ''
    monkeypatch.setattr(gate.ci,'docker',docker)
    original = tagged('relay_source_world_write' if where == 'initialization' else 'relay_network',RuntimeError('SECRET_CANARY'))
    cleanup = tagged('relay_cleanup',policy.ReviewRefused('OWNERSHIP'))
    supervisor = Mock(children={}); supervisor.start_all.side_effect = original
    if where == 'cleanup': supervisor.close.side_effect = cleanup
    hosted = Mock(side_effect=original if where == 'initialization' else None,return_value=supervisor)
    monkeypatch.setattr(gate.RelaySupervisor,'hosted',hosted)
    sql = Mock(side_effect=AssertionError('Unexpected SQL')); monkeypatch.setattr(gate.psycopg,'connect',sql)
    node,signer = tmp_path/'node',tmp_path/'signer'; node.touch(); signer.touch()
    state = ['preflight']
    with pytest.raises(Exception) as caught: gate.run(node,signer,state)
    assert caught.value is (cleanup if where == 'cleanup' else original)
    output = capsys.readouterr().out
    assert 'SECRET_CANARY' not in output and 'SECRET_CANARY' not in gate.failure(state,caught.value)
    if where == 'cleanup':
        assert state == ['cleanup'] and not any(args[0] == 'rm' for args in calls)
        assert 'checkpoint=cleanup' not in output and supervisor.close.call_count == 2
    else:
        assert state == ['relay'] and 'checkpoint=cleanup' in output
        assert sum(args[0] == 'rm' for args in calls) == 2
        if where == 'startup': assert supervisor.close.call_count == 2
    sql.assert_not_called()
