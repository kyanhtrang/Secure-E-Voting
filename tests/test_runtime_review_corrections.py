"""F1/F2/F3 isolated regressions. No VMware, real custody or database access."""
from copy import deepcopy
import errno
import hashlib
import json
import os
from pathlib import Path
import py_compile
import runpy
import subprocess
import sys
from unittest.mock import Mock
from uuid import uuid4

import pytest

from deployment import local_runtime_transition as t
from deployment.local_demo_policy import ReviewRefused, canonical
from tests.test_local_runtime_transition import lab, releases, linux, materials, enrolled, prepared, authorize


def test_boot_contract_allowlist():
    old={'approval':{'boot_id':str(uuid4()),'machine_id':'m','product_uuid':'p','plan_digest':'same'},'custody_directory':'old'}
    new=deepcopy(old); fresh=str(uuid4()); new['approval']['boot_id']=fresh; new['custody_directory']='new'
    t.boot_only(old,new,'new',fresh)
    for field in ('machine_id','product_uuid','plan_digest'):
        altered=deepcopy(new); altered['approval'][field]='changed'
        with pytest.raises(ReviewRefused): t.boot_only(old,altered,'new',fresh)


@pytest.mark.parametrize('arguments,expected',[
    ([b'/bin/bash',b'-c',b'sleep 1; cp local_runtime_frontend.mjs somewhere'],False),
    ([b'/usr/bin/python3',b'-c',b'print("local_demo_runtime.py")'],False),
    ([b'/usr/bin/python3',b'-I',b'-B',b'/opt/app/scripts/local_demo_runtime.py',b'run'],True),
    ([b'/usr/bin/python3',b'-B',b'-m',b'deployment.local_runtime_worker',b'web_admin'],True),
    ([b'/usr/bin/python3',b'-I',b'-S',b'-B',b'/opt/app/deployment/local_runtime_relay_worker.py'],True),
    ([b'/opt/node/bin/node',b'/opt/app/deployment/local_runtime_frontend.mjs'],True),
    ([b'/opt/bin/signer-custom'],True),
])
def test_quiescence_matches_launch_arguments_not_incidental_text(arguments,expected):
    assert t.runtime_command(arguments,{'signer':'/opt/bin/signer-custom'}) is expected


def host(lab): return json.loads(lab['runtime_path'].read_bytes())['approval']['host_review']


def reapprove(lab,target=None):
    m=lab['manager']; request=m.boot_request(lab['python'],target=target,host_review=host(lab))
    return m.reapprove_boot(lab['python'],request,'REAPPROVE_BOOT '+t.digest(canonical(request)))


@pytest.fixture(scope='module')
def boot_fault_lab(releases,materials):
    # One isolated enrolled fixture for the filesystem matrix, not a real DB.
    # Avoid repeating source installation/import validation for each fsync index.
    patch=pytest.MonkeyPatch(); generator=lab.__wrapped__(releases,materials,patch)
    data=next(generator); enrolled(data)
    try: yield data
    finally:
        try: next(generator)
        except StopIteration: pass
        patch.undo()


def filesystem_verify(manager,lab):
    # Fault tests reuse already independently validated, immutable source exports.
    # Keep real generation hashes, path checks, contract checks and live-boot mock.
    def verify(name,python,*,live=True):
        descriptor=manager.check(name); path=manager.path(name)
        plan=t.plan_json(t.private_read(path/'evote-local-demo-plan.json'))
        runtime=json.loads(t.private_read(path/'evote-local-runtime.json'))
        if live: t.guest_check(descriptor['release'],python,path/'evote-local-demo-plan.json',path/'evote-local-runtime.json')
        return descriptor,plan,runtime
    return verify


@linux
@pytest.mark.parametrize('mode',['timestamp','unchecked','sourceless'])
def test_manifest_and_probe_reject_excluded_executable_cache(lab,mode):
    root=lab['root']/('cache-'+mode); root.mkdir(mode=0o700)
    module=root/'marker_module.py'; source=b'MARKER="APPROVED"\n'; cached=b'MARKER="CACHED__"\n'
    module.write_bytes(source)
    release=t.identity(root,'a'*40)
    module.write_bytes(cached); before=module.stat()
    if mode == 'sourceless':
        py_compile.compile(str(module),cfile=str(root/'hidden.pyc'),doraise=True)
    else:
        invalidation=py_compile.PycInvalidationMode.UNCHECKED_HASH if mode == 'unchecked' else py_compile.PycInvalidationMode.TIMESTAMP
        py_compile.compile(str(module),doraise=True,invalidation_mode=invalidation)
    module.write_bytes(source); os.utime(module,ns=(before.st_atime_ns,before.st_mtime_ns))
    assert release['files']['marker_module.py'] == hashlib.sha256(module.read_bytes()).hexdigest()
    # Original vulnerability: -B alone reads the cached module.
    if mode != 'sourceless':
        result=subprocess.run([str(lab['python']),'-I','-B','-c',
            'import sys;sys.path.insert(0,sys.argv[1]);import marker_module;print(marker_module.MARKER)',str(root)],capture_output=True)
        assert result.stdout.strip() == b'CACHED__'
    with pytest.raises(RuntimeError): t.identity(root,'a'*40)
    with pytest.raises(RuntimeError): t.probe(release,lab['python'],'build',identifiers={})


@linux
def test_bootstrap_rejects_cache_before_any_project_import(lab):
    root=lab['root']/'bootstrap'; (root/'scripts').mkdir(parents=True,mode=0o700); (root/'deployment').mkdir(mode=0o700)
    script=root/'scripts/local_demo_transition.py'
    script.write_bytes((Path(t.__file__).resolve().parents[1]/'scripts/local_demo_transition.py').read_bytes())
    marker=lab['root']/'UNREVIEWED_IMPORT'
    module=root/'deployment/local_demo_policy.py'
    module.write_text('from pathlib import Path\nPath('+repr(str(marker))+').write_text("unsafe")\n')
    py_compile.compile(str(module),doraise=True,invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    module.write_text('# reviewed harmless source\n')
    result=subprocess.run([str(lab['python']),'-I','-B',str(script),'manifest'],capture_output=True)
    assert result.returncode == 2 and result.stderr == b'REFUSED transition\n' and not marker.exists()


@linux
def test_bootstrap_rejects_unapproved_source_before_project_import(lab):
    root=lab['root']/'source-bootstrap'; (root/'scripts').mkdir(parents=True,mode=0o700); (root/'deployment').mkdir(mode=0o700)
    script=root/'scripts/local_demo_transition.py'
    script.write_bytes((Path(t.__file__).resolve().parents[1]/'scripts/local_demo_transition.py').read_bytes())
    for name in ('local_demo_policy.py','local_runtime_custody.py','local_runtime_transition.py'):
        (root/'deployment'/name).write_text('# reviewed stub\n')
    namespace=runpy.run_path(str(script)); expected=namespace['inventory_digest'](namespace['clean_source'](root)); tool=namespace['tool_digest']()
    marker=lab['root']/'BAD_SOURCE_IMPORTED'
    (root/'deployment/local_demo_policy.py').write_text('from pathlib import Path\nPath('+repr(str(marker))+').write_text("bad")\n')
    result=subprocess.run([str(lab['python']),'-I','-B',str(script),'manifest','--tool-digest',tool,'--coordinator-digest',expected],capture_output=True)
    assert result.returncode == 2 and not marker.exists() and result.stderr == b'REFUSED transition\n'


@linux
def test_coordinator_clean_bootstrap_positive_and_no_cache_repopulation(lab):
    root=Path(t.__file__).resolve().parents[1]; script=root/'scripts/local_demo_transition.py'
    namespace=runpy.run_path(str(script)); before=namespace['clean_source'](root)
    command=[str(lab['python']),'-I','-B',str(script),'manifest','--source',lab['old']['root'],
        '--revision',lab['old']['revision'],'--python',str(lab['python']),
        '--python-digest',t.digest(lab['python'].read_bytes()),'--tool-digest',namespace['tool_digest'](),
        '--coordinator-digest',namespace['inventory_digest'](before)]
    result=subprocess.run(command,capture_output=True)
    assert result.returncode == 0 and json.loads(result.stdout) == lab['old']
    assert namespace['clean_source'](root) == before
    command[-1]='0'*64
    result=subprocess.run(command,capture_output=True)
    assert result.returncode == 2 and result.stderr == b'REFUSED transition\n'


@linux
def test_clean_source_positive_and_historical_corrected_children(lab):
    root=lab['root']/'clean'; root.mkdir(mode=0o755); (root/'marker_module.py').write_text('MARKER="APPROVED"\n')
    bootstrap=Path(t.__file__).resolve().parents[1]/'scripts/local_demo_transition.py'
    script='import runpy,sys; runpy.run_path(sys.argv[1])["clean_source"](sys.argv[2]);sys.path.insert(0,sys.argv[2]);import marker_module;print(marker_module.MARKER)'
    result=subprocess.run([str(lab['python']),'-I','-B','-c',script,str(bootstrap),str(root)],capture_output=True)
    assert result.returncode == 0 and result.stdout.strip() == b'APPROVED'
    assert not list(root.rglob('*.pyc'))
    for release in (lab['old'],lab['new']):
        before=t.identity(release['root'],release['revision'])
        # Historical worker launch has no -B: RO source must still prevent cache
        # creation. Root probes/managed controllers explicitly use -B.
        command=[str(lab['python']),'-I','-c',
            'import sys;sys.path.insert(0,sys.argv[1]);import deployment.local_runtime_worker as w;assert str(w.ROOT)==sys.argv[1];print("SOURCE_CHILD")',release['root']]
        result=subprocess.run(command,cwd=release['root'],user=61004,group=61004,extra_groups=[],
            env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent'},capture_output=True)
        assert result.returncode == 0 and result.stdout == b'SOURCE_CHILD\n'
        t.probe(release,lab['python'],'build',identifiers=lab['plan']['identifiers'])
        assert t.identity(release['root'],release['revision']) == before


@linux
def test_boot_reapproval_preserves_plan_ciphertext_and_never_decrypts(lab,monkeypatch):
    m=lab['manager']; old=enrolled(lab); before=m.check(old)
    lab['current_boot']['id']=str(uuid4())
    with pytest.raises(ReviewRefused): m.verify(old,lab['python'])
    with pytest.raises(ReviewRefused): m.recover(lab['python'])
    with monkeypatch.context() as patch:
        patch.setattr(t,'seal',Mock(side_effect=AssertionError('BOOT must not rewrap')))
        patch.setattr(t,'unseal',Mock(side_effect=AssertionError('BOOT must not decrypt')))
        new=reapprove(lab)
    after=m.check(new)
    for key in ('custody.enc','evote-local-demo-plan.json','original-runtime.json','original-plan.json'):
        assert after['files'][key] == before['files'][key]
    assert m.active()[0] == new and after['release'] == before['release']
    assert m.recover(lab['python']) == new


@linux
def test_all_normal_paths_remain_stale_and_share_boot_gate(lab,monkeypatch):
    m=lab['manager']; old=enrolled(lab); lab['current_boot']['id']=str(uuid4())
    monkeypatch.setattr(t,'managed_child',Mock(side_effect=AssertionError('Stale launch must not start')))
    with m.locked(controller=False) as gate_fd:
        with pytest.raises(ReviewRefused): m.launch(lab['python'],gate_fd)
        with pytest.raises(BlockingIOError):
            with m.locked(): m.boot_request(lab['python'],host_review=host(lab))
    with m.locked():
        for operation in (lambda:m.prepare(lab['new'],lab['python'],lab['password'],'old authorization'),
            lambda:m.switch(old,lab['python'],lab['password'],'old authorization'),
            lambda:m.switch(old,lab['python'],lab['password'],'old authorization',rollback=True),
            lambda:m.recover(lab['python'])):
            with pytest.raises(ReviewRefused): operation()
    assert m.active()[0] == old


@linux
@pytest.mark.parametrize('mutation',['machine_id','product_uuid','host_review','stale_authorization','confirmation'])
def test_boot_reapproval_refuses_unrelated_or_unapproved_changes(lab,monkeypatch,mutation):
    m=lab['manager']; old=enrolled(lab); lab['current_boot']['id']=str(uuid4())
    if mutation in {'machine_id','product_uuid'}:
        real=t.observe_boot
        def altered(*args):
            value=real(*args); value[mutation]='changed'; return value
        monkeypatch.setattr(t,'observe_boot',altered)
        with pytest.raises(ReviewRefused): m.boot_request(lab['python'],host_review=host(lab))
    elif mutation == 'host_review':
        with pytest.raises(ReviewRefused): m.boot_request(lab['python'],host_review='old ack silently inherited')
    else:
        request=m.boot_request(lab['python'],host_review=host(lab)); confirmation='REAPPROVE_BOOT '+t.digest(canonical(request))
        if mutation == 'stale_authorization': lab['current_boot']['id']=str(uuid4())
        else: confirmation='UNAUTHORIZED'
        with pytest.raises(ReviewRefused): m.reapprove_boot(lab['python'],request,confirmation)
    assert m.active()[0] == old


@linux
def test_repeated_boot_source_prepare_and_boot_derived_rollback(lab):
    m=lab['manager']; original=enrolled(lab)
    for _ in range(2):
        lab['current_boot']['id']=str(uuid4()); reapprove(lab)
    live_old=m.active()[0]
    new=m.prepare(lab['new'],lab['python'],lab['password'],authorize(m,'PREPARE',lab,release=lab['new']))
    assert json.loads(t.private_read(m.path(new)/'evote-local-runtime.json'))['approval']['boot_id'] == lab['current_boot']['id']
    m.switch(new,lab['python'],lab['password'],authorize(m,'ACTIVATE',lab,name=new))
    lab['current_boot']['id']=str(uuid4()); active=reapprove(lab)
    with pytest.raises(ReviewRefused): m.describe('ROLLBACK',lab['python'],name=live_old)
    rollback_copy=reapprove(lab,live_old)
    assert m.active()[0] == active  # BOOT of target cannot implicitly roll back.
    with pytest.raises(ReviewRefused): m.switch(rollback_copy,lab['python'],lab['password'],'bad',rollback=True)
    m.switch(rollback_copy,lab['python'],lab['password'],authorize(m,'ROLLBACK',lab,name=rollback_copy),rollback=True)
    assert m.boot_origin(m.active()[0]) == original


@linux
def test_stale_first_enrollment_and_selector_loss_fail_closed(lab):
    m=lab['manager']; lab['current_boot']['id']=str(uuid4())
    with pytest.raises(ReviewRefused): enrolled(lab)
    ack=host(lab)
    request=m.describe('ENROLL_STALE',lab['python'],release=lab['old'],plan_path=lab['plan_path'],runtime_path=lab['runtime_path'],host_review=ack)
    original=m.enroll(lab['old'],lab['plan_path'],lab['runtime_path'],lab['python'],lab['password'],
        'ENROLL_STALE '+t.digest(canonical(request)),stale=True,host_review=ack)
    with pytest.raises(FileNotFoundError): m.active()
    boot_copy=reapprove(lab,original)
    assert m.active()[0] == boot_copy
    (m.root/'active.json').unlink()  # Simulated selector loss, not a supported action.
    with pytest.raises(ReviewRefused): m.boot_request(lab['python'],target=original,host_review=ack)
    with pytest.raises(FileNotFoundError): m.recover(lab['python'])


@linux
def test_enroll_stale_requires_an_actually_different_boot(lab,monkeypatch):
    m=lab['manager']; ack=host(lab)
    monkeypatch.setattr(t,'unseal',Mock(side_effect=AssertionError('Wrong mode must not use custody')))
    with pytest.raises(ReviewRefused):
        m.describe('ENROLL_STALE',lab['python'],release=lab['old'],plan_path=lab['plan_path'],runtime_path=lab['runtime_path'],host_review=ack)
    with pytest.raises(ReviewRefused):
        m.enroll(lab['old'],lab['plan_path'],lab['runtime_path'],lab['python'],lab['password'],'bad',stale=True,host_review=ack)
    assert not list(m.root.iterdir())


@linux
@pytest.mark.parametrize('point',range(1,22))
def test_boot_staging_fsync_failure_keeps_selected_generation(boot_fault_lab,monkeypatch,point):
    lab=boot_fault_lab; m=lab['manager']; old=m.active()[0]; lab['current_boot']['id']=str(uuid4())
    real=os.fsync; count=0
    def fail(fd):
        nonlocal count
        count+=1
        if count == point: raise OSError(errno.ENOSPC,'synthetic boot fault')
        return real(fd)
    with monkeypatch.context() as patch:
        patch.setattr(m,'verify',filesystem_verify(m,lab))
        request=m.boot_request(lab['python'],host_review=host(lab)); confirmation='REAPPROVE_BOOT '+t.digest(canonical(request))
        patch.setattr(os,'fsync',fail)
        with pytest.raises(OSError): m.reapprove_boot(lab['python'],request,confirmation)
    selected=m.active()[0]
    # Faults in final selector/audit synchronization may already select complete
    # new state. Earlier failures leave old state, which remains stale/refused.
    if selected == old:
        with pytest.raises(ReviewRefused): filesystem_verify(m,lab)(old,lab['python'])
    else: filesystem_verify(m,lab)(selected,lab['python'])


@linux
@pytest.mark.parametrize('boundary',['enrollment_lock','selected'])
def test_initial_boot_failure_never_guesses_missing_selector(lab,monkeypatch,boundary):
    m=lab['manager']; lab['current_boot']['id']=str(uuid4()); ack=host(lab)
    request=m.describe('ENROLL_STALE',lab['python'],release=lab['old'],plan_path=lab['plan_path'],runtime_path=lab['runtime_path'],host_review=ack)
    original=m.enroll(lab['old'],lab['plan_path'],lab['runtime_path'],lab['python'],lab['password'],
        'ENROLL_STALE '+t.digest(canonical(request)),stale=True,host_review=ack)
    request=m.boot_request(lab['python'],target=original,host_review=ack)
    real=m.write
    def fail(path,raw):
        real(path,raw)
        if Path(path).name == 'enrollment-locked.json': raise OSError('initial selector not committed')
    with monkeypatch.context() as patch:
        if boundary == 'enrollment_lock': patch.setattr(m,'write',fail)
        else: patch.setattr(m,'audit',Mock(side_effect=OSError('selected before journal')))
        with pytest.raises(OSError): m.reapprove_boot(lab['python'],request,'REAPPROVE_BOOT '+t.digest(canonical(request)))
    if boundary == 'enrollment_lock':
        with pytest.raises(FileNotFoundError): m.recover(lab['python'])
        with pytest.raises(ReviewRefused): m.boot_request(lab['python'],target=original,host_review=ack)
    else: assert m.recover(lab['python']) == request['new_generation']


@linux
@pytest.mark.parametrize('boundary',['before_replace','after_replace','journal'])
def test_boot_selector_reconciliation_never_rewraps(lab,monkeypatch,boundary):
    m=lab['manager']; old=enrolled(lab); lab['current_boot']['id']=str(uuid4())
    request=m.boot_request(lab['python'],host_review=host(lab)); confirm='REAPPROVE_BOOT '+t.digest(canonical(request))
    real=os.replace
    def replacement(*args,**kwargs):
        if boundary == 'before_replace': raise OSError('interrupted boot selector')
        real(*args,**kwargs); raise OSError('interrupted boot selector')
    with monkeypatch.context() as patch:
        if boundary == 'journal': patch.setattr(m,'audit',Mock(side_effect=OSError('interrupted boot journal')))
        else: patch.setattr(os,'replace',replacement)
        with pytest.raises(OSError): m.reapprove_boot(lab['python'],request,confirm)
    monkeypatch.setattr(t,'seal',Mock(side_effect=AssertionError('Recovery cannot rewrap')))
    if boundary == 'before_replace':
        assert m.active()[0] == old
        with pytest.raises(ReviewRefused): m.recover(lab['python'])
    else: assert m.recover(lab['python']) == request['new_generation']
