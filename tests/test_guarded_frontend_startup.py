"""Offline regressions plus opt-in real Linux, root-owned frontend execution.

Run Linux tests as root in a disposable checkout with locked Linux dependencies:
EVOTE_FRONTEND_LINUX_NODE=/absolute/root-owned/node pytest this_file.py
No Docker, VM approval, SQL, application key generation or network backend needed.
"""
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
from unittest.mock import Mock

import pytest

from deployment import local_demo_policy as policy
from deployment import local_runtime_worker as worker


@pytest.fixture(autouse=True)
def isolated_linux_identities():
    if sys.platform == 'linux' and os.geteuid() == 0 and os.environ.get('EVOTE_FRONTEND_LINUX_NODE'):
        import pwd
        import grp
        for identity in (61001,61002,61003,61004):
            with pytest.raises(KeyError): pwd.getpwuid(identity)
            with pytest.raises(KeyError): grp.getgrgid(identity)


def test_index_without_optimized_modules_is_not_ready():
    client = Mock()
    client.get.return_value = Mock(status_code=200,text='<html>index only</html>')
    assert not worker.frontend_modules(client,'http://127.0.0.1:5173')


def test_optimized_import_failure_is_not_ready():
    client = Mock()
    client.get.side_effect = [Mock(status_code=200,text='import React from "/cache/deps/react.js"'),
        Mock(status_code=200),Mock(status_code=200),Mock(status_code=200),Mock(status_code=500)]
    assert not worker.frontend_modules(client,'http://127.0.0.1:5173')


def test_protocol_categories_are_fixed_and_short():
    assert {'config_loading','dependency_cache','premature_process_exit','readiness_timeout',
        'listener_ownership'} <= worker.FRONTEND_FAILURES
    assert all(len(('REFUSED frontend_'+category+'\n').encode()) < 65 for category in worker.FRONTEND_FAILURES)


@pytest.mark.parametrize('category',['config_loading','dependency_cache','premature_process_exit',
    'readiness_timeout','listener_ownership'])
def test_startup_diagnostics_do_not_forward_untrusted_child_output(category,monkeypatch,capsys):
    import io
    from types import SimpleNamespace
    process=Mock(pid=123)
    frame=('REFUSED frontend_'+category+'\n').encode() if category in {'config_loading','dependency_cache'} else b''
    process.stdout=io.BytesIO(frame+b'PRIVATE_OUTPUT_CANARY\n')
    process.poll.return_value=0 if category == 'premature_process_exit' else None
    spawn=Mock(return_value=process)
    monkeypatch.setattr(worker.subprocess,'Popen',spawn)
    monkeypatch.setattr(worker,'verify_binary',lambda *a:Path('/approved/node'))
    monkeypatch.setattr(worker,'frontend_cache',lambda *a:Path('/private/cache'))
    monkeypatch.setattr(worker,'web_environment',lambda *a:{})
    monkeypatch.setattr(worker,'frontend_modules',lambda *a:category == 'listener_ownership')
    monkeypatch.setattr(worker,'owns_listener',lambda *a:False)
    monkeypatch.setattr(worker.signal,'signal',lambda *a:None)
    monkeypatch.setattr(worker.threading,'Thread',lambda target,**k:SimpleNamespace(start=target))
    clock=iter([0,21] if category == 'readiness_timeout' else [0,0])
    monkeypatch.setattr(worker.time,'monotonic',lambda:next(clock))
    with pytest.raises(Exception):
        worker.web(dict(plan={},service='web_admin',node='node',node_digest='digest',package={'public':{}}))
    captured=capsys.readouterr()
    assert captured.out == 'REFUSED frontend_'+category+'\n'
    assert 'PRIVATE_OUTPUT_CANARY' not in captured.out+captured.err
    assert spawn.call_args.kwargs['stderr'] == subprocess.DEVNULL


@pytest.mark.skipif(sys.platform != 'linux' or not hasattr(os,'geteuid') or os.geteuid() != 0
    or not os.environ.get('EVOTE_FRONTEND_LINUX_NODE'),reason='Opt-in Linux reproduction with locked Node/Vite')
def test_real_runner_only_still_requires_writable_dependency_cache():
    import socket
    import tempfile
    import time
    import httpx
    if (policy.ROOT/'frontend/node_modules/.vite/deps/_metadata.json').exists():
        pytest.skip('Cold-cache reproduction requires a fresh isolated dependency install')
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    node=os.environ['EVOTE_FRONTEND_LINUX_NODE']
    with tempfile.TemporaryFile() as log:
        child=subprocess.Popen([node,str(policy.ROOT/'frontend/node_modules/vite/bin/vite.js'),
            '--configLoader','runner','--mode','local-demo','--host','127.0.0.1','--port',str(port),'--strictPort'],
            cwd=policy.ROOT/'frontend',user=61001,group=61001,extra_groups=[],
            env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent'},stdout=log,stderr=log)
        try:
            deadline=time.monotonic()+10; text=''
            with httpx.Client(trust_env=False,timeout=1) as client:
                while time.monotonic() < deadline and child.poll() is None:
                    try:
                        client.get('http://127.0.0.1:'+str(port)+'/src/main.tsx')
                        time.sleep(0.2)
                    except httpx.TransportError: time.sleep(0.05)
                    log.seek(0); text=log.read(16384).decode(errors='replace')
                    if 'EACCES' in text and '/.vite/deps' in text: break
            assert 'EACCES' in text and '/.vite/deps' in text
        finally:
            if child.poll() is None: child.terminate()
            child.wait(timeout=15)


@pytest.mark.skipif(sys.platform != 'linux' or not hasattr(os,'geteuid') or os.geteuid() != 0
    or not os.environ.get('EVOTE_FRONTEND_LINUX_NODE'),reason='Opt-in isolated Linux root + locked native Node/dependencies required')
@pytest.mark.parametrize('service,uid',[('web_admin',61001),('web_a',61002),('web_b',61003)])
def test_real_nonroot_frontend_http_modules_and_immutable_tree(service,uid):
    """Real worker+Node/Vite; zero mocks, three separate UID/GIDs and caches."""
    import httpx
    import shutil
    import pwd
    node = Path(os.environ['EVOTE_FRONTEND_LINUX_NODE'])
    # Refuse use of an existing system identity: these are disposable numeric UIDs.
    try: pwd.getpwuid(uid)
    except KeyError: pass
    else: pytest.fail('Test UID already exists; choose an isolated Linux host')
    for path in (policy.ROOT,policy.ROOT/'frontend',policy.ROOT/'frontend/node_modules'):
        assert path.stat().st_uid == 0 and not path.stat().st_mode & 0o022
    # No service writes anywhere in source, not merely node_modules chmod checks.
    watched = [p for p in (policy.ROOT/'frontend').rglob('*') if p.is_file() and not p.is_symlink()]
    before = {str(p):(p.stat().st_size,p.stat().st_mtime_ns) for p in watched}
    plan = policy.new_plan()
    parent = Path('/var/cache')/('evote-local-'+plan['identifiers']['profile'].replace('-',''))
    parent.mkdir(mode=0o755)
    directory = parent/service; directory.mkdir(mode=0o700); os.chown(directory,uid,uid)
    config = dict(service=service,plan=plan,node=str(node),node_digest=hashlib.sha256(node.read_bytes()).hexdigest(),
        package=dict(keys={},passwords={},verifiers={},public={
            name:{'pin':__import__('base64').urlsafe_b64encode(bytes([i])*32).decode().rstrip('='),
                'spki':'public-fixture','fingerprint':'0'*64}
            for i,name in enumerate(('ra_signing','tally_decryption','manifest_signing','evidence_signing','publication_signing'),1)}))
    command = [sys.executable,'-c',
        'import json,sys; from deployment.local_runtime_worker import web,validate_configuration; c=json.load(sys.stdin); validate_configuration(c,c["service"]); web(c)']
    process = None
    try:
        # Private caches cannot be read by either other test frontend identity.
        other = 61004
        denied = subprocess.run([sys.executable,'-c','import os,sys; sys.exit(0 if os.access(sys.argv[1],os.R_OK|os.W_OK|os.X_OK) else 1)',str(directory)],
            user=other,group=other,extra_groups=[],capture_output=True)
        assert denied.returncode == 1
        writable = subprocess.run([sys.executable,'-c',
            'import os,sys; sys.exit(1 if any(os.access(p,os.W_OK) for p in sys.argv[1:]) else 0)',
            str(policy.ROOT/'frontend'),str(policy.ROOT/'frontend/node_modules'),str(policy.ROOT/'frontend/vite.config.ts')],
            user=uid,group=uid,extra_groups=[],capture_output=True)
        assert writable.returncode == 0
        process = subprocess.Popen(command,cwd=policy.ROOT,user=uid,group=uid,extra_groups=[],umask=0o077,
            env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        process.stdin.write(json.dumps(config).encode()); process.stdin.close()
        assert select.select([process.stdout],[],[],35)[0], 'Worker readiness timeout'
        frame = process.stdout.readline(65)
        assert frame == b'READY\n', 'Sanitized worker frame: '+repr(frame)
        with httpx.Client(trust_env=False,timeout=5) as client:
            origin = 'http://127.0.0.1:'+str(policy.SERVICES[service]['port'])
            assert worker.frontend_modules(client,origin)
            assert client.get(origin+'/src/main.tsx').headers['x-frame-options'] == 'DENY'
            assert client.get(origin+'/',headers={'Host':'untrusted.invalid'}).status_code == 403
            assert client.get(origin+'/api/v1/vote/ballots',headers={'Authorization':'Bearer test-only'}).status_code != 200
        assert list(directory.glob('run-*/deps/_metadata.json')), 'Actual dependency optimization required'
        after = {str(p):(p.stat().st_size,p.stat().st_mtime_ns) for p in (policy.ROOT/'frontend').rglob('*') if p.is_file() and not p.is_symlink()}
        assert before == after, 'Immutable frontend modified'
        process.send_signal(signal.SIGTERM); process.wait(timeout=20)
        assert process.returncode == 0
        assert not process.stdout.read(), 'No unrestricted subprocess output'
    finally:
        if process is not None and process.poll() is None:
            process.terminate(); process.wait(timeout=20)
        # Only this newly created disposable profile, after owned child shutdown.
        assert parent.parent == Path('/var/cache') and parent.name.endswith(plan['identifiers']['profile'].replace('-',''))
        if process is None or process.poll() is not None: shutil.rmtree(parent)


@pytest.mark.skipif(sys.platform != 'linux' or not hasattr(os,'geteuid') or os.geteuid() != 0
    or not os.environ.get('EVOTE_FRONTEND_LINUX_NODE'),reason='Opt-in Linux root cache isolation test')
@pytest.mark.parametrize('mutation',['missing','owner','group','mode','symlink','parent_write','parent_symlink'])
def test_actual_cache_ownership_and_nofollow_refusal(mutation):
    import shutil
    plan = policy.new_plan()
    parent = Path('/var/cache')/('evote-local-'+plan['identifiers']['profile'].replace('-',''))
    parent.mkdir(mode=0o755)
    directory=parent/'web_admin'; directory.mkdir(mode=0o700); os.chown(directory,61001,61001)
    try:
        if mutation == 'missing': directory.rmdir()
        elif mutation == 'owner': os.chown(directory,0,61001)
        elif mutation == 'group': os.chown(directory,61001,61002)
        elif mutation == 'mode': directory.chmod(0o750)
        elif mutation == 'parent_write': parent.chmod(0o777)
        elif mutation == 'symlink':
            directory.rename(parent/'other'); directory.symlink_to(parent/'other',target_is_directory=True)
        elif mutation == 'parent_symlink':
            parent.rename(parent.with_name(parent.name+'-target'))
            parent.symlink_to(parent.with_name(parent.name+'-target'),target_is_directory=True)
        command=[sys.executable,'-c',
            'import json,sys; from deployment.local_runtime_worker import frontend_cache; frontend_cache(json.load(sys.stdin),"web_admin")']
        result=subprocess.run(command,input=json.dumps(plan).encode(),cwd=policy.ROOT,
            user=61001,group=61001,extra_groups=[],env={'PATH':'/usr/bin:/bin'},capture_output=True)
        assert result.returncode != 0
        assert not list(directory.glob('run-*')) if directory.is_dir() else True
    finally:
        assert parent.parent == Path('/var/cache')
        if parent.is_symlink():
            parent.unlink(); shutil.rmtree(parent.with_name(parent.name+'-target'))
        else: shutil.rmtree(parent)
