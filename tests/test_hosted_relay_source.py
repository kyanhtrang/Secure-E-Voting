"""Public-source snapshot tests; OS metadata is modeled, not Linux attestation."""
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from deployment import hosted_relay_source as source, local_demo_policy as policy


@pytest.fixture
def staging(monkeypatch,tmp_path):
    plan = policy.new_plan(); modes,overrides = {},{}
    native_metadata = source.metadata
    def metadata(path):
        info = native_metadata(path)
        result = dict(st_mode=stat.S_IFMT(info.st_mode)|modes.get(path,0o755 if stat.S_ISDIR(info.st_mode) else 0o600),
            st_uid=0,st_dev=info.st_dev,st_ino=info.st_ino,st_nlink=info.st_nlink)
        result.update(overrides.get(path,{})); return SimpleNamespace(**result)
    monkeypatch.setattr(source,'PARENT',tmp_path)
    monkeypatch.setattr(source,'authorize',Mock())  # No hosted flags or real root privileges are fabricated.
    monkeypatch.setattr(source,'metadata',metadata)
    monkeypatch.setattr(source,'os',SimpleNamespace(open=os.open,fdopen=os.fdopen,fsync=os.fsync,
        O_WRONLY=os.O_WRONLY,O_CREAT=os.O_CREAT,O_EXCL=os.O_EXCL,O_NOFOLLOW=getattr(os,'O_NOFOLLOW',0),
        chmod=lambda path,mode:modes.__setitem__(path,mode)))
    return SimpleNamespace(plan=plan,parent=tmp_path,modes=modes,overrides=overrides)


def test_snapshot_contains_only_exact_reviewed_public_modules_and_preserves_originals(staging):
    snapshot = source.HostedRelaySource.create(staging.plan)
    assert set(snapshot.root.iterdir()) == {snapshot.root/'deployment'}
    assert {p.name for p in (snapshot.root/'deployment').iterdir()} == {
        'local_runtime_relay_worker.py','local_demo_policy.py','local_runtime_boundary.py'}
    for name in source.FILES:
        assert (snapshot.root/'deployment'/name).read_bytes() == (policy.ROOT/'deployment'/name).read_bytes()
        assert staging.modes[snapshot.root/'deployment'/name] == 0o444
    assert staging.modes[snapshot.root] == staging.modes[snapshot.root/'deployment'] == 0o555
    snapshot.verify(); snapshot.close(); snapshot.close()
    assert snapshot.closed and not snapshot.root.exists()


def test_snapshot_bootstrap_imports_are_self_contained_with_site_disabled(staging):
    snapshot = source.HostedRelaySource.create(staging.plan)
    try:
        # No FD arguments: the unchanged environment guard must refuse before
        # Docker access, stdin parsing, socket wrapping or any relay startup.
        # -B matches the read-only runtime package. Text mode normalizes Windows
        # newlines for this import test; the separate 55 frame tests stay strict.
        result = subprocess.run([sys.executable,'-I','-S','-B',str(snapshot.root/'deployment/local_runtime_relay_worker.py')],
            input='',capture_output=True,text=True,timeout=10)
        assert result.returncode == 2
        assert result.stdout == 'REFUSED relay relay_worker_environment policy_error\n' and result.stderr == ''
    finally: snapshot.close()


@pytest.mark.parametrize('defect',['owner','inode','symlink','hardlink','write','directory_write','content','extra_file'])
def test_changed_or_foreign_snapshot_refuses_use_and_cleanup(staging,defect):
    snapshot = source.HostedRelaySource.create(staging.plan)
    path = snapshot.root/'deployment'/'local_demo_policy.py'
    if defect == 'owner': staging.overrides[path] = {'st_uid':1001}
    elif defect == 'inode': staging.overrides[path] = {'st_ino':source.metadata(path).st_ino+1}
    elif defect == 'symlink': staging.overrides[path] = {'st_mode':stat.S_IFLNK|0o777}
    elif defect == 'hardlink': staging.overrides[path] = {'st_nlink':2}
    elif defect == 'write': staging.modes[path] = 0o666
    elif defect == 'directory_write': staging.modes[snapshot.root] = 0o777
    elif defect == 'content': path.write_bytes(b'SYNTHETIC_TAMPER')
    elif defect == 'extra_file': (snapshot.root/'unknown').write_bytes(b'SYNTHETIC_PRESERVE')
    for operation in (snapshot.verify,snapshot.close):
        with pytest.raises(policy.ReviewRefused) as caught: operation()
        assert caught.value.container_predicate == 'relay_source_snapshot'
    assert snapshot.root.exists() and path.exists() and not snapshot.closed


def test_unsafe_parent_is_rejected_before_any_snapshot_creation(staging):
    staging.modes[staging.parent] = 0o777
    with pytest.raises(policy.ReviewRefused): source.HostedRelaySource.create(staging.plan)
    assert list(staging.parent.iterdir()) == []


def test_invalid_source_bound_plan_is_rejected_before_copying(staging):
    staging.plan['source_digest'] = '0'*64
    with pytest.raises(policy.ReviewRefused): source.HostedRelaySource.create(staging.plan)
    assert list(staging.parent.iterdir()) == []


def test_partial_copy_cleanup_removes_only_its_own_public_files(staging,monkeypatch):
    original_open = source.os.open
    calls = []
    def interrupted(path,*args):
        calls.append(path)
        if len(calls) == 2: raise OSError('SYNTHETIC_COPY_FAILURE')
        return original_open(path,*args)
    monkeypatch.setattr(source.os,'open',interrupted)
    with pytest.raises(OSError): source.HostedRelaySource.create(staging.plan)
    assert list(staging.parent.iterdir()) == []


def test_snapshot_is_hosted_only_and_has_no_arbitrary_source_or_destination_api(monkeypatch):
    from scripts import voting_postgres_ci
    guard = Mock(side_effect=RuntimeError('SYNTHETIC_NOT_HOSTED'))
    monkeypatch.setattr(voting_postgres_ci,'require_ci',guard)
    with pytest.raises(RuntimeError): source.HostedRelaySource.create(policy.new_plan())
    guard.assert_called_once_with()
    text = (policy.ROOT/'deployment/hosted_relay_source.py').read_text()
    assert "PARENT = Path('/run')" in text
    assert 'rmtree' not in text and 'psycopg' not in text and 'SecretStr' not in text


def test_original_local_factory_and_security_guards_are_preserved():
    text = (policy.ROOT/'deployment/local_runtime_relay.py').read_text()
    assert 'manager.code = HostedRelaySource.create(source.plan)' in text
    assert 'manager.worker_root = manager.code.root' in text
    assert 'if self.code is not None: self.code.verify()' in text
    assert 'self.code,self.worker_root = None,ROOT' in text
    assert 'cwd=self.worker_root' in text and 'extra_groups=[]' in text
