"""Local-only bootstrap diagnostic regressions; no workers, Docker or SQL start."""
import builtins
import io
import json
import queue
from pathlib import Path
import runpy
import socket
import struct
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from deployment import local_demo_policy as policy, local_runtime_relay as relay, local_runtime_relay_worker as worker
from scripts import guarded_local_runtime_ci as gate
from tests.test_guarded_local_runtime_relay import endpoint


def test_only_exact_ready_frame_succeeds():
    assert relay.accept_ready(b'READY\n') is None


@pytest.mark.parametrize('frame',[
    b'',None,'READY\n',b'READY',b'READY \n',b'READY\nSECRET_CANARY',b'\xffSECRET_CANARY',b'A'*66,
    b'REFUSED relay arbitrary_secret policy_error\n',b'REFUSED relay relay_worker_parent SECRET_CANARY\n',
    b'REFUSED relay relay_worker_parent policy_error',b'REFUSED relay relay_worker_parent policy_error\n\n'])
def test_unrecognized_or_unbounded_child_output_fails_without_reflecting_it(frame):
    with pytest.raises(Exception) as caught: relay.accept_ready(frame)
    assert caught.value.container_predicate == ('relay_ready_eof' if frame == b'' else 'relay_ready_frame')
    assert 'SECRET_CANARY' not in gate.failure(['relay'],caught.value)


@pytest.mark.parametrize('predicate',sorted(policy.WORKER_BOOT_PREDICATES))
def test_every_allowed_refusal_is_a_failure_with_original_bootstrap_site(predicate):
    frame=('REFUSED relay '+predicate+' policy_error\n').encode()
    assert len(frame) <= 65
    with pytest.raises(policy.ReviewRefused) as caught: relay.accept_ready(frame)
    assert caught.value.container_predicate == predicate and caught.value.worker_category == 'policy_error'
    assert gate.failure(['relay'],caught.value) == f'FAIL guarded_local_runtime stage=relay predicate={predicate} category=assertion_error worker_category=policy_error'


@pytest.mark.parametrize('error,category',[
    (policy.ReviewRefused('OWNERSHIP'),'policy_error'),(PermissionError('SECRET_CANARY'),'permission_error'),
    (FileNotFoundError('SECRET_CANARY'),'file_error'),(ImportError('SECRET_CANARY'),'import_error'),
    (OSError('SECRET_CANARY'),'os_error'),(RuntimeError('SECRET_CANARY'),'bootstrap_error')])
def test_exception_categories_are_fixed_and_do_not_include_exception_text(error,category):
    assert worker.boot_category(error,policy.ReviewRefused) == category
    frame=('REFUSED relay relay_worker_bootstrap '+category+'\n').encode()
    with pytest.raises(policy.ReviewRefused) as caught: relay.accept_ready(frame)
    output=gate.failure(['relay'],caught.value)
    assert output.endswith('worker_category='+category) and 'SECRET_CANARY' not in output


@pytest.mark.parametrize('category',['SECRET_CANARY',None,{},['permission_error']])
def test_parent_formatter_cannot_reflect_untrusted_worker_category(category):
    error=policy.ReviewRefused('LIFECYCLE');error.container_predicate='relay_startup';error.worker_category=category
    assert gate.failure(['relay'],error) == 'FAIL guarded_local_runtime stage=relay predicate=relay_startup category=assertion_error'


def test_private_config_delivery_is_unchanged():
    process=Mock();config={'public':'test'};response=Mock()
    relay.send_config(process,config,response)
    process.stdin.write.assert_called_once_with(policy.canonical(config)+b'\n')
    process.stdin.flush.assert_called_once_with();process.stdin.close.assert_called_once_with()
    response.get.assert_not_called()


@pytest.mark.parametrize('frame',[b'READY\n',b'',b'SECRET_CANARY',None])
def test_failed_config_write_never_succeeds_or_reflects_unknown_output(frame):
    original=BrokenPipeError('SECRET_CANARY');process=Mock();process.stdin.write.side_effect=original
    response=Mock();response.get.return_value=frame
    with pytest.raises(BrokenPipeError) as caught:relay.send_config(process,{},response)
    assert caught.value is original and original.container_predicate == 'relay_config_pipe'
    assert 'SECRET_CANARY' not in gate.failure(['relay'],original)
    response.get.assert_called_once_with(timeout=1)


def test_early_worker_refusal_survives_a_broken_config_pipe():
    process=Mock();process.stdin.write.side_effect=BrokenPipeError('SECRET_CANARY')
    response=Mock();response.get.return_value=b'REFUSED relay relay_worker_docker_access policy_error\n'
    with pytest.raises(policy.ReviewRefused) as caught:relay.send_config(process,{},response)
    assert caught.value.container_predicate == 'relay_worker_docker_access' and caught.value.worker_category == 'policy_error'
    assert 'SECRET_CANARY' not in gate.failure(['relay'],caught.value)


def test_absent_early_refusal_preserves_original_config_failure():
    original=BrokenPipeError('SECRET_CANARY');process=Mock();process.stdin.write.side_effect=original
    response=Mock();response.get.side_effect=queue.Empty
    with pytest.raises(BrokenPipeError) as caught:relay.send_config(process,{},response)
    assert caught.value is original and original.container_predicate == 'relay_config_pipe'


@pytest.fixture
def boot(monkeypatch):
    boot_id='00000000-0000-4000-8000-000000000001'
    cfg=dict(profile='00000000-0000-4000-8000-000000000002',kind='ra',endpoint=vars(endpoint()),
        parent_pid=42,parent_uid=0,boot=boot_id,inode=123)
    local_os=SimpleNamespace(geteuid=Mock(return_value=1001),access=Mock(return_value=False),R_OK=4,W_OK=2,
        fstat=Mock(return_value=SimpleNamespace(st_ino=123)),getppid=Mock(return_value=42))
    monkeypatch.setattr(worker,'os',local_os)
    listener=Mock(family=socket.AF_INET,type=socket.SOCK_STREAM)
    listener.getsockopt.return_value=1;listener.getsockname.return_value=('127.0.0.1',55432)
    unix=getattr(socket,'AF_UNIX',1)  # Emulated Linux family; no Unix socket is opened on Windows.
    control=Mock(family=unix);control.getsockopt.return_value=struct.pack('3i',42,0,0)
    sockets=Mock(side_effect=[listener,control])
    monkeypatch.setattr(worker,'socket',SimpleNamespace(socket=sockets,AF_INET=socket.AF_INET,SOCK_STREAM=socket.SOCK_STREAM,
        AF_UNIX=unix,SOL_SOCKET=socket.SOL_SOCKET,SO_ACCEPTCONN=socket.SO_ACCEPTCONN,SO_PEERCRED=17))
    read_boot=Mock(return_value=boot_id);monkeypatch.setattr(Path,'read_text',read_boot)
    serving=Mock(return_value=object());running=Mock()
    monkeypatch.setattr(worker,'serve',serving);monkeypatch.setattr(worker,'asyncio',SimpleNamespace(run=running))
    def invoke(raw=None):
        content=json.dumps(cfg).encode()+b'\n' if raw is None else raw
        monkeypatch.setattr(worker,'sys',SimpleNamespace(platform='linux',argv=['worker','3','4'],
            stdin=SimpleNamespace(buffer=io.BytesIO(content))))
        return worker.main()
    return SimpleNamespace(cfg=cfg,os=local_os,listener=listener,control=control,read_boot=read_boot,
        serving=serving,running=running,invoke=invoke)


def test_worker_valid_bootstrap_keeps_inherited_listener_and_parent_checks(boot,capsys):
    assert boot.invoke() == 0
    boot.running.assert_called_once();boot.serving.assert_called_once()
    assert capsys.readouterr().out == ''  # READY is emitted only by actual serve().


@pytest.mark.parametrize('defect,predicate,category',[
    ('root','relay_worker_environment','policy_error'),('docker_access','relay_worker_docker_access','policy_error'),
    ('unexpected_config','relay_worker_config','policy_error'),('wrong_endpoint','relay_endpoint','policy_error'),
    ('wrong_boot','relay_worker_boot','policy_error'),('unreadable_boot','relay_worker_boot','permission_error'),
    ('lan','relay_worker_listener','policy_error'),('inode','relay_worker_listener','policy_error'),
    ('peer_uid','relay_worker_parent','policy_error'),('peer_pid','relay_worker_parent','policy_error'),
    ('serve','relay_worker_serve','os_error')])
def test_worker_failures_are_bounded_and_never_bypass_original_guards(boot,capsys,defect,predicate,category):
    if defect == 'root':boot.os.geteuid.return_value=0
    elif defect == 'docker_access':boot.os.access.return_value=True
    elif defect == 'unexpected_config':boot.cfg['SECRET_CANARY']='SECRET_CANARY'
    elif defect == 'wrong_endpoint':boot.cfg['endpoint']['address']='127.0.0.1'
    elif defect == 'wrong_boot':boot.read_boot.return_value='different'
    elif defect == 'unreadable_boot':boot.read_boot.side_effect=PermissionError('SECRET_CANARY')
    elif defect == 'lan':boot.listener.getsockname.return_value=('0.0.0.0',55432)
    elif defect == 'inode':boot.os.fstat.return_value.st_ino=456
    elif defect == 'peer_uid':boot.control.getsockopt.return_value=struct.pack('3i',42,1001,0)
    elif defect == 'peer_pid':boot.control.getsockopt.return_value=struct.pack('3i',43,0,0)
    elif defect == 'serve':boot.running.side_effect=OSError('SECRET_CANARY')
    assert boot.invoke() == 2
    output=capsys.readouterr();expected='REFUSED relay '+predicate+' '+category+'\n'
    assert output.out == expected and output.err == '' and len(expected.encode()) <= 65
    if defect != 'serve':boot.running.assert_not_called()
    with pytest.raises(policy.ReviewRefused) as caught:relay.accept_ready(output.out.encode())
    assert 'SECRET_CANARY' not in gate.failure(['relay'],caught.value)


@pytest.mark.parametrize('failure,category',[(ImportError('SECRET_CANARY'),'import_error'),(PermissionError('SECRET_CANARY'),'permission_error')])
def test_failure_before_main_emits_only_fixed_import_frame(monkeypatch,capsys,failure,category):
    original_import=builtins.__import__
    def blocked(name,*args,**kwargs):
        if name.startswith('deployment.'):raise failure
        return original_import(name,*args,**kwargs)
    monkeypatch.setattr(sys,'path',list(sys.path))
    monkeypatch.setattr(builtins,'__import__',blocked)
    with pytest.raises(SystemExit) as caught:runpy.run_path(str(policy.ROOT/'deployment/local_runtime_relay_worker.py'),run_name='__main__')
    assert caught.value.code == 2
    output=capsys.readouterr()
    assert output.out == 'REFUSED relay relay_worker_import '+category+'\n' and output.err == ''
