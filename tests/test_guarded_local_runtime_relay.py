"""Offline transport regressions. No Docker, PostgreSQL or relay listener starts."""
import asyncio
from copy import deepcopy
from dataclasses import replace
import io
import json
from pathlib import Path
import socket
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from deployment import local_demo_policy as policy, local_runtime_boundary as boundary
from deployment import local_runtime_relay as relay, local_runtime_relay_worker as worker
from scripts import guarded_local_runtime_ci as gate
from tests.test_guarded_local_runtime import approval, raw_container_fixture
from tests.test_guarded_local_runtime_containers import evidence


def endpoint(kind='ra'):
    return boundary.Endpoint(kind,'a'*64 if kind == 'ra' else 'b'*64,'c'*64,'d'*64,
        '172.28.0.2' if kind == 'ra' else '172.28.0.3','172.28.0.0/24','172.28.0.1','2026-11-28T00:00:00.123Z',100)


@pytest.mark.parametrize('field,value',[
    ('kind','other'),('container_id','a'*63),('network_id','b'*63),('endpoint_id',''),
    ('address','127.0.0.1'),('address','0.0.0.0'),('address','172.28.1.2'),('address','172.28.0.1'),
    ('address','172.28.0.0'),('address','172.28.0.255'),('address','::1'),('subnet','0.0.0.0/0'),
    ('subnet','8.8.8.0/24'),('subnet','172.28.0.1/24'),('gateway','172.29.0.1'),
    ('container_pid',True),('container_pid',1),('started_at','untrusted'),
])
def test_only_canonical_private_owned_endpoints_are_eligible(field,value):
    with pytest.raises(Exception) as caught: replace(endpoint(),**{field:value}).validate()
    assert caught.value.container_predicate == 'relay_endpoint'


def endpoint_evidence(monkeypatch):
    plan = policy.new_plan()
    actual,image,volume,network = raw_container_fixture(plan)
    actual['State'].update(Pid=100,StartedAt=endpoint().started_at)
    actual['NetworkSettings']['Networks'][plan['network']] = dict(NetworkID='c'*64,EndpointID='d'*64,
        IPAddress='172.28.0.2',IPPrefixLen=24,Gateway='')
    network.update(Id='c'*64,EnableIPv6=False,IPAM=dict(Driver='default',Config=[dict(Subnet='172.28.0.0/24',Gateway='172.28.0.1')]),
        Containers={'a'*64:dict(Name=plan['databases']['ra']['container'],EndpointID='d'*64,IPv4Address='172.28.0.2/24',IPv6Address='')})
    owned,_ = evidence(plan,monkeypatch,actual)
    def inspect(*args):
        return image if args[0] == '--type=image' else volume if args[0] == '--type=volume' else network if args[0] == '--type=network' else actual
    monkeypatch.setattr(owned,'inspect',inspect)
    return owned,actual,network


def test_live_endpoint_cross_checks_both_docker_views_and_internal_gateway_semantics(monkeypatch):
    owned,actual,network = endpoint_evidence(monkeypatch)
    assert owned.endpoint('ra') == endpoint()
    # Internal bridges have an IPAM bridge address but no container default gateway.
    assert actual['NetworkSettings']['Networks'][owned.plan['network']]['Gateway'] == ''
    assert network['IPAM']['Config'][0]['Gateway'] == endpoint().gateway


@pytest.mark.parametrize('mutation',['network_id','endpoint','ip','prefix','gateway','extra_attachment',
    'foreign_member','ipv6','multiple_subnets','stopped','replacement','missing_endpoint'])
def test_inconsistent_or_foreign_network_evidence_fails_closed(monkeypatch,mutation):
    owned,actual,network = endpoint_evidence(monkeypatch)
    attachment = actual['NetworkSettings']['Networks'][owned.plan['network']]
    if mutation == 'network_id': attachment['NetworkID'] = 'e'*64
    elif mutation == 'endpoint': attachment['EndpointID'] = 'e'*64
    elif mutation == 'ip': attachment['IPAddress'] = '172.28.0.3'
    elif mutation == 'prefix': attachment['IPPrefixLen'] = 16
    elif mutation == 'gateway': attachment['Gateway'] = '172.28.0.1'
    elif mutation == 'extra_attachment': actual['NetworkSettings']['Networks']['external'] = {}
    elif mutation == 'foreign_member': network['Containers']['e'*64] = {}
    elif mutation == 'ipv6': network['EnableIPv6'] = True
    elif mutation == 'multiple_subnets': network['IPAM']['Config'].append(deepcopy(network['IPAM']['Config'][0]))
    elif mutation == 'stopped': actual['State']['Running'] = False
    elif mutation == 'replacement': actual['Id'] = 'e'*64
    elif mutation == 'missing_endpoint': network['Containers'] = {}
    with pytest.raises(Exception): owned.endpoint('ra')


@pytest.mark.parametrize('changed',['started_at','container_pid','endpoint_id','address','network_id','container_id'])
def test_stale_endpoint_or_container_restart_invalidates_existing_lease(changed):
    supervisor = object.__new__(relay.RelaySupervisor)
    child = SimpleNamespace(endpoint=endpoint())
    values = dict(started_at='2026-11-28T00:00:01Z',container_pid=101,endpoint_id='e'*64,
        address='172.28.0.4',network_id='e'*64,container_id='e'*64)
    supervisor._collect = Mock(return_value=replace(endpoint(),**{changed:values[changed]}))
    with pytest.raises(policy.ReviewRefused) as caught: supervisor._same_endpoint('ra',child)
    assert caught.value.container_predicate == 'relay_endpoint_changed'


@pytest.mark.parametrize('kind,port',[('ra',55432),('voting',55433)])
@pytest.mark.parametrize('address',['127.0.0.1','0.0.0.0','192.168.1.10','::1'])
def test_inherited_listener_contract_is_exact_ipv4_loopback(kind,port,address):
    listener = Mock(family=socket.AF_INET,type=socket.SOCK_STREAM)
    listener.getsockopt.return_value = 1; listener.getsockname.return_value = (address,port)
    if address == '127.0.0.1': worker.validate_listener(listener,kind)
    else:
        with pytest.raises(policy.ReviewRefused): worker.validate_listener(listener,kind)


def test_partial_startup_stops_only_owned_children_in_reverse_order():
    supervisor = object.__new__(relay.RelaySupervisor)
    calls = []; supervisor.children = {}; supervisor.journal_lock = __import__('threading').Lock(); supervisor.journal = io.StringIO()
    def start(kind):
        calls.append(('start',kind))
        if kind == 'voting': raise OSError('SECRET_CANARY')
        supervisor.children[kind] = object()
    def stop(kind): calls.append(('stop',kind)); del supervisor.children[kind]
    supervisor.start_one = start; supervisor.stop_one = stop
    with pytest.raises(OSError): supervisor.start_all()
    assert calls == [('start','ra'),('start','voting'),('stop','ra')]
    assert not supervisor.children and supervisor.closed and supervisor.journal.closed


def test_occupied_listener_cannot_be_adopted_and_does_not_start_worker(monkeypatch):
    supervisor = object.__new__(relay.RelaySupervisor)
    supervisor.closed = False; supervisor.children = {}; supervisor.plan = policy.new_plan()
    supervisor._collect = Mock(return_value=endpoint()); supervisor._reachable = Mock()
    listener = Mock(); listener.bind.side_effect = OSError('SECRET_CANARY occupied')
    monkeypatch.setattr(relay.socket,'socket',Mock(return_value=listener))
    launch = Mock(); monkeypatch.setattr(relay.subprocess,'Popen',launch)
    with pytest.raises(OSError) as caught: supervisor.start_one('ra')
    assert caught.value.container_predicate == 'relay_listener'
    listener.bind.assert_called_once_with(('127.0.0.1',55432)); listener.close.assert_called_once_with()
    launch.assert_not_called(); assert not supervisor.children


def test_missing_owned_container_prevents_connect_or_bind(monkeypatch):
    supervisor = object.__new__(relay.RelaySupervisor)
    supervisor.closed = False; supervisor.children = {}; supervisor._collect = Mock(side_effect=policy.ReviewRefused('OWNERSHIP'))
    connect = Mock(); bind = Mock()
    monkeypatch.setattr(relay.socket,'create_connection',connect); monkeypatch.setattr(relay.socket,'socket',bind)
    with pytest.raises(policy.ReviewRefused): supervisor.start_one('ra')
    connect.assert_not_called(); bind.assert_not_called()


def test_reverse_shutdown_preserves_original_journal_and_never_deletes_resources():
    supervisor = object.__new__(relay.RelaySupervisor); supervisor.children = {'ra':object(),'voting':object()}
    supervisor.journal = io.StringIO(); supervisor.journal_lock = __import__('threading').Lock(); calls = []
    def stop(kind): calls.append(kind); del supervisor.children[kind]
    supervisor.stop_one = stop; supervisor.close()
    assert calls == ['voting','ra'] and supervisor.journal.closed
    source = (policy.ROOT/'deployment/local_runtime_relay.py').read_text()
    for forbidden in ('unlink(','rmtree(','docker(\'rm','volume\',\'rm'): assert forbidden not in source


def test_process_exit_invalidates_transport_without_falling_back_to_direct_sql():
    supervisor = object.__new__(relay.RelaySupervisor); supervisor.closed = False; supervisor.plan = policy.new_plan()
    child = SimpleNamespace(invalid=False,ready=True,process=Mock(),endpoint=endpoint())
    child.process.poll.return_value = 2; supervisor.children = {'ra':child}
    supervisor._collect = Mock(return_value=endpoint()); supervisor._invalidate = Mock()
    with pytest.raises(policy.ReviewRefused) as caught: supervisor.verify('ra')
    assert caught.value.container_predicate == 'relay_identity'; supervisor._invalidate.assert_called_once_with(child)


def test_guarded_sql_does_not_connect_when_transport_verification_fails(monkeypatch):
    monkeypatch.setattr(gate.ci,'require_ci',Mock())
    transport = SimpleNamespace(verify=Mock(side_effect=policy.ReviewRefused('IDENTITY')))
    connect = Mock(); monkeypatch.setattr(gate.psycopg,'connect',connect)
    with pytest.raises(policy.ReviewRefused): gate.raw_connect(policy.new_plan(),'ra','ra_auth_login',Mock(),transport=transport)
    connect.assert_not_called(); transport.verify.assert_called_once_with('ra')


def test_worker_lease_loss_closes_listener_and_all_active_streams(monkeypatch,capsys):
    async def check():
        control_reader = SimpleNamespace(readline=AsyncMock(side_effect=[b'OK\n',b'']))
        control_writer = SimpleNamespace(write=Mock(),drain=AsyncMock(),close=Mock(),wait_closed=AsyncMock())
        remote_reader = SimpleNamespace(read=AsyncMock(side_effect=asyncio.CancelledError()))
        outgoing = Mock()
        closed = asyncio.Event()
        server = SimpleNamespace(close=Mock(side_effect=closed.set),wait_closed=AsyncMock())
        monkeypatch.setattr(worker.asyncio,'open_connection',AsyncMock(return_value=(control_reader,control_writer)))
        async def start(callback,**kwargs):
            # A waiting client is closed on failed controller consent; no
            # upstream TCP connection may be made after that loss.
            asyncio.create_task(callback(remote_reader,outgoing)); return server
        monkeypatch.setattr(worker.asyncio,'start_server',start)
        loop = asyncio.get_running_loop(); monkeypatch.setattr(loop,'add_signal_handler',Mock())
        await asyncio.wait_for(worker.serve(Mock(),Mock(),endpoint()),1)
        assert closed.is_set(); outgoing.close.assert_called()
        # Close on the latched lease failure, then idempotently at final teardown.
        assert control_writer.close.call_count == 2
        control_writer.close.assert_called_with()
        assert worker.asyncio.open_connection.call_count == 1
    asyncio.run(check()); assert capsys.readouterr().out == 'READY\n'


def test_restart_always_stops_then_recollects_instead_of_adopting_stale_process():
    supervisor = object.__new__(relay.RelaySupervisor); supervisor.closed = False; supervisor.children = {'ra':object()}
    calls = []; supervisor.stop_one = lambda kind:calls.append(('stop',kind)); supervisor.start_one = lambda kind:calls.append(('start',kind))
    supervisor.restart('ra'); assert calls == [('stop','ra'),('start','ra')]


@pytest.mark.parametrize('mismatch',['pid_identity','boot'])
def test_wrong_process_identity_or_vm_restart_never_signals(monkeypatch,mismatch):
    supervisor = object.__new__(relay.RelaySupervisor); supervisor.plan = policy.new_plan(); supervisor.boot = 'current'
    ref = SimpleNamespace(boot_id='previous' if mismatch == 'boot' else 'current')
    child = SimpleNamespace(process=Mock(pid=100),ref=ref,pidfd=42)
    child.process.poll.return_value = None; supervisor.children = {'ra':child}; supervisor._invalidate = Mock()
    monkeypatch.setattr(relay,'observe',Mock(return_value=ref if mismatch == 'boot' else None))
    kill = Mock(); monkeypatch.setattr(relay.signal,'pidfd_send_signal',kill,raising=False)
    with pytest.raises(policy.ReviewRefused) as caught: supervisor.stop_one('ra')
    assert caught.value.container_predicate == 'relay_cleanup' and 'ra' in supervisor.children
    kill.assert_not_called()


@pytest.mark.parametrize('where',['observe','signal'])
def test_confirmed_owned_child_exit_during_eof_shutdown_is_safe(monkeypatch,where):
    supervisor = object.__new__(relay.RelaySupervisor); supervisor.plan = policy.new_plan(); supervisor.boot = 'current'
    ref = SimpleNamespace(boot_id='current'); process = Mock(pid=100); process.poll.side_effect = [None,0]
    child = SimpleNamespace(process=process,ref=ref,pidfd=42,thread=None)
    supervisor.children = {'ra':child}; supervisor._invalidate = Mock(); supervisor._record = Mock()
    observation = Mock(return_value=ref,side_effect=FileNotFoundError() if where == 'observe' else None)
    monkeypatch.setattr(relay,'observe',observation)
    kill = Mock(side_effect=ProcessLookupError()); monkeypatch.setattr(relay.signal,'pidfd_send_signal',kill,raising=False)
    close = Mock(); monkeypatch.setattr(relay.os,'close',close)
    supervisor.stop_one('ra')
    assert not supervisor.children; process.wait.assert_called_once_with(timeout=20); close.assert_called_once_with(42)
    if where == 'observe': kill.assert_not_called()
    else: kill.assert_called_once_with(42,relay.signal.SIGTERM)


def test_supervision_journal_contains_only_public_process_identity_and_endpoint_digest(tmp_path):
    supervisor = object.__new__(relay.RelaySupervisor); supervisor.journal = (tmp_path/'journal').open('w+'); supervisor.journal_lock = __import__('threading').Lock()
    supervisor._record('ready',SimpleNamespace(ref=SimpleNamespace(pid=123,uid=999),inode=456,endpoint=endpoint()))
    supervisor.journal.seek(0); raw = supervisor.journal.read(); supervisor.journal.close()
    saved = json.loads(raw)
    assert set(saved) == {'event','pid','uid','listener_inode','endpoint_digest'}
    assert endpoint().address not in raw and len(saved['endpoint_digest']) == 64


def test_byte_pump_preserves_opaque_bytes_and_half_close_without_sql_interpretation():
    async def check():
        reader = SimpleNamespace(read=AsyncMock(side_effect=[b'opaque\x00\xff',b'']))
        writer = SimpleNamespace(write=Mock(),drain=AsyncMock(),can_write_eof=Mock(return_value=True),write_eof=Mock())
        await worker.pump(reader,writer)
        writer.write.assert_called_once_with(b'opaque\x00\xff'); writer.write_eof.assert_called_once_with()
    asyncio.run(check())


@pytest.mark.parametrize('response',[b'',b'NO\n',b'OK SECRET_CANARY\n'])
def test_closed_or_untrusted_controller_lease_is_rejected(response):
    async def check():
        lease = worker.Lease(SimpleNamespace(readline=AsyncMock(return_value=response)),SimpleNamespace(write=Mock(),drain=AsyncMock(),close=Mock()))
        with pytest.raises(policy.ReviewRefused): await lease.check()
    asyncio.run(check())


@pytest.mark.parametrize('failure',[b'',TimeoutError()])
def test_failed_lease_cannot_consume_a_delayed_ok_for_another_connection(failure):
    async def check():
        reader = SimpleNamespace(readline=AsyncMock(side_effect=[failure,b'OK\n']))
        writer = SimpleNamespace(write=Mock(),drain=AsyncMock(),close=Mock())
        lease = worker.Lease(reader,writer)
        with pytest.raises((policy.ReviewRefused,TimeoutError)): await lease.check()
        assert lease.failed
        with pytest.raises(policy.ReviewRefused): await lease.check()
        assert reader.readline.call_count == 1 and writer.write.call_count == 1
        writer.close.assert_called_once_with()
    asyncio.run(check())


def test_runtime_public_contract_requires_distinct_credential_free_relay_accounts():
    from scripts import local_demo_runtime as runtime
    assert 'relay_accounts' in runtime.FIELDS
    source = (policy.ROOT/'deployment/local_runtime_relay.py').read_text()
    worker_source = (policy.ROOT/'deployment/local_runtime_relay_worker.py').read_text()
    for forbidden in ('psycopg','SecretStr','Custody','SIGKILL','os.kill('): assert forbidden not in source+worker_source
    assert "extra_groups=[]" in source and "'-I','-S'" in source
    assert "listener.bind(('127.0.0.1',database_spec(self.plan,kind)['port']))" in source
    assert 'endpoint.address,5432' in worker_source and 'pass_fds=' in source
    assert 'relay_accounts' not in (policy.ROOT/'deployment/local_runtime_worker.py').read_text()


def test_ci_keeps_isolated_transport_real_sql_and_existing_regressions():
    import yaml
    workflow = yaml.safe_load((policy.ROOT/'.github/workflows/guarded-local-runtime.yml').read_text())
    script = '\n'.join(s.get('run','') for s in workflow['jobs']['guarded-local-runtime']['steps'])
    for command in ('npm --prefix frontend test','npm --prefix frontend run build','test:browser','test:voting-browser',
        'test:admin-browser','test:tally-browser','test:board-browser','go test -count=1 ./...','--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,RUNNER_OS,RUNNER_TEMP'):
        assert command in script
    assert 'relay' in gate.STAGES
    for source in ('deployment/local_runtime_containers.py','scripts/guarded_local_runtime_ci.py'):
        assert "'--publish'" not in (policy.ROOT/source).read_text()
    text = (policy.ROOT/'scripts/guarded_local_runtime_ci.py').read_text()
    assert "ci.docker('restart',ids['ra'])" in text and 'signal.pidfd_send_signal(child.pidfd,signal.SIGKILL)' in text
    assert "boundary=lambda kind=kind:transport.verify(kind)" in text


def test_transport_failure_output_is_allowlisted_and_sanitized():
    for stage in ('relay','restart','cleanup'):
        error = RuntimeError('SECRET_CANARY'); error.container_predicate = 'relay_endpoint_changed'
        assert gate.failure([stage],error) == f'FAIL guarded_local_runtime stage={stage} predicate=relay_endpoint_changed category=assertion_error'
        error.container_predicate = 'SECRET_CANARY'
        assert 'SECRET_CANARY' not in gate.failure([stage],error)
