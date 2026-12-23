"""Synthetic only. Linux filesystem tests do not attest VMware power loss/SQL."""
from copy import deepcopy
import errno
import hashlib
import json
import os
from pathlib import Path
import sys
from unittest.mock import Mock
from uuid import uuid4

import pytest
from pydantic import SecretStr

from deployment import local_runtime_transition as t
from deployment.local_demo_policy import new_plan, canonical, fingerprint, ReviewRefused
from deployment.local_runtime_custody import seal, unseal
from tests.test_guarded_full_election import materials


@pytest.mark.parametrize('field',['identifiers','services','transport','postgres_image','migration_heads','keys','execution_ready'])
def test_plan_allowlist_rejects_other_changes(field):
    old=new_plan(); new=deepcopy(old); new['source_digest']='f'*64; new[field]='unauthorized'
    with pytest.raises(ReviewRefused): t.source_only(old,new)


def test_contract_allowlist_and_release_scope():
    old={'approval':{'plan_digest':'a'},'custody_directory':'old','registry_directory':'registry','accounts':{'a':[1,1]}}
    new=deepcopy(old); new['approval']['plan_digest']='b'; new['custody_directory']='new'
    t.contract_only(old,new,'new','b')
    new['accounts']['a']=[2,2]
    with pytest.raises(ReviewRefused): t.contract_only(old,new,'new','b')
    with pytest.raises(ReviewRefused): t.release_changes({'files':{}},{'files':{'backend/admin/service.py':'changed'}})


def test_guest_approval_is_dispatched_to_selected_release(monkeypatch):
    verify=Mock(return_value={'validated':'selected-source'})
    monkeypatch.setattr(t,'probe',verify)
    release={'root':'/historical-source'}
    assert t.guest_check(release,'python','plan','runtime') == {'validated':'selected-source'}
    verify.assert_called_once_with(release,'python','guest','plan','runtime')


def test_original_plan_bom_support_keeps_duplicate_rejection():
    assert t.plan_json(b'\xef\xbb\xbf{"a":1}') == {'a':1}
    with pytest.raises(Exception): t.plan_json(b'\xef\xbb\xbf{"a":1,"a":2}')


@pytest.mark.parametrize('field,value',[('execution_ready',0),('version',2.0)])
def test_source_allowlist_rejects_python_equal_json_type_changes(field,value):
    old=new_plan(); new=deepcopy(old); new['source_digest']='f'*64; new[field]=value
    with pytest.raises(ReviewRefused): t.source_only(old,new)


def test_contract_allowlist_rejects_numeric_type_substitution():
    old={'approval':{'plan_digest':'a'},'custody_directory':'old','accounts':{'a':[1,1]}}
    new=deepcopy(old); new['approval']['plan_digest']='b'; new['custody_directory']='new'; new['accounts']['a']=[1.0,1]
    with pytest.raises(ReviewRefused): t.contract_only(old,new,'new','b')


def test_rewrap_preserves_complete_payload_and_public_material(materials):
    old=new_plan(); new=deepcopy(old); new['source_digest']='f'*64
    password=SecretStr('synthetic-transition-passphrase')
    original=seal(old,materials,password)
    payload=unseal(old,original,password)
    updated=seal(new,payload,password)
    assert updated != original and canonical(unseal(new,updated,password)) == canonical(materials)
    assert t.Custody.public_inventory(unseal(new,updated,password)) == t.Custody.public_inventory(materials)
    assert t.key_ids(old) == t.key_ids(new)
    for blob,plan,pw in ((original,new,password),(updated,old,password),
        (original,old,SecretStr('incorrect-passphrase')),(original[:-1]+bytes([original[-1]^1]),old,password)):
        with pytest.raises(ReviewRefused): unseal(plan,blob,pw)


linux = pytest.mark.skipif(sys.platform != 'linux' or not hasattr(os,'geteuid') or os.geteuid() != 0
    or not os.environ.get('EVOTE_TRANSITION_OLD_SOURCE'),reason='Opt-in isolated Linux root historical/corrected source fixtures')


@pytest.fixture(scope='module')
def releases():
    old=Path(os.environ['EVOTE_TRANSITION_OLD_SOURCE']); new=Path(os.environ['EVOTE_TRANSITION_NEW_SOURCE'])
    return t.identity(old,'489af915698a0a2bd82c29ce836cd6f76ef383c6'),t.identity(new,'a'*40)


@pytest.fixture
def lab(releases,materials,monkeypatch):
    import tempfile
    import shutil
    root=Path(tempfile.mkdtemp(prefix='evote-transition-test-',dir='/var/lib')); root.chmod(0o700)
    for name in ('store','registry','inputs'): (root/name).mkdir(mode=0o700)
    manager=t.Generations(root/'store',root/'registry')
    password=SecretStr('synthetic-transition-passphrase')
    python=Path(sys.executable)
    old_release,new_release=releases
    identifiers=new_plan()['identifiers']
    plan=t.probe(old_release,python,'build',identifiers=identifiers)
    plan_path=root/'inputs/evote-local-demo-plan.json'; plan_path.write_bytes(canonical(plan)); plan_path.chmod(0o600)
    leaf=root/('evote-local-'+identifiers['profile'].replace('-','')); leaf.mkdir(mode=0o700)
    original=seal(plan,materials,password); (leaf/'custody.enc').write_bytes(original); (leaf/'custody.enc').chmod(0o600)
    binary=Path(os.environ.get('EVOTE_TRANSITION_NATIVE_SIGNER','/usr/bin/true'))  # Execution evidence comes from the real journey.
    node=Path(os.environ['EVOTE_FRONTEND_LINUX_NODE'])
    runtime=dict(approval=dict(plan_digest=fingerprint(plan),machine_id='a'*32,product_uuid=str(uuid4()),boot_id=str(uuid4()),
        host_review='APPROVED dedicated VM; no shares; no host DB forwarding; dedicated pinned SSH'),
        containers={'ra':'a'*64,'voting':'b'*64},accounts={name:[62000+i,62000+i] for i,name in enumerate(t.SERVICES)},
        relay_accounts={'ra':[62100,62100],'voting':[62101,62101]},custody_directory=str(leaf),
        registry_directory=str(root/'registry'),tally_evidence=str(root/'retained-evidence'),publisher_evidence=str(root/'retained-mirror'),
        python=str(python),python_digest=t.digest(python.read_bytes()),node=str(node),node_digest=t.digest(node.read_bytes()),
        signer=str(binary),signer_digest=t.digest(binary.read_bytes()))
    runtime_path=root/'inputs/evote-local-runtime.json'; runtime_path.write_bytes(canonical(runtime)); runtime_path.chmod(0o600)
    public=t.Custody.public_inventory(materials); ids=t.key_ids(plan)
    exports={'public-key-fingerprints.json':public,'public-trust.json':dict(authority=public['manifest_signing']['pin'],
        evidence=public['evidence_signing']['pin'],evidence_key_id=ids['evidence'],publication=public['publication_signing']['pin'],
        publication_key_id=ids['publication'])}
    for name,value in exports.items():
        target=root/'registry'/name; target.write_bytes(canonical(value)); target.chmod(0o600)
    # Deliberately nonempty synthetic retained election/evidence sentinel. No SQL
    # is used by the transition; this is not a live PostgreSQL preservation test.
    state=root/'retained-state.json'; state.write_bytes(b'{"ballots":[1],"tombstones":[2],"tally":"retained","publication":"retained"}')
    before=state.read_bytes()
    current_boot={'id':runtime['approval']['boot_id']}
    def live(release,python,plan_path,runtime_path):
        contract=json.loads(Path(runtime_path).read_bytes())
        if contract['approval']['boot_id'] != current_boot['id']: raise ReviewRefused('IDENTITY')
    guest=Mock(side_effect=live); monkeypatch.setattr(t,'guest_check',guest)
    def observed(release,python,plan_path,runtime_path):
        approval=dict(json.loads(Path(runtime_path).read_bytes())['approval']); approval['boot_id']=current_boot['id']; return approval
    monkeypatch.setattr(t,'observe_boot',observed)
    # Real source probes, encryption, files, locks, hashes and subprocesses.
    data=dict(manager=manager,root=root,old=old_release,new=new_release,password=password,python=python,
        plan=plan,plan_path=plan_path,runtime_path=runtime_path,original=original,leaf=leaf,guest=guest,current_boot=current_boot)
    try: yield data
    finally:
        assert state.read_bytes() == before and (leaf/'custody.enc').read_bytes() == original
        manager.close(); assert root.parent == Path('/var/lib') and root.name.startswith('evote-transition-test-')
        shutil.rmtree(root)  # Disposable fixture only, no production cleanup API.


def authorize(manager,action,lab,**kwargs):
    request=manager.describe(action,lab['python'],**kwargs)
    return action+' '+t.digest(canonical(request))


def enrolled(lab):
    manager=lab['manager']
    confirmation=authorize(manager,'ENROLL',lab,release=lab['old'],plan_path=lab['plan_path'],runtime_path=lab['runtime_path'])
    return manager.enroll(lab['old'],lab['plan_path'],lab['runtime_path'],lab['python'],lab['password'],confirmation)


def prepared(lab):
    manager=lab['manager']; old=enrolled(lab)
    confirmation=authorize(manager,'PREPARE',lab,release=lab['new'])
    return old,manager.prepare(lab['new'],lab['python'],lab['password'],confirmation)


@linux
def test_real_sources_enrollment_prepare_activate_recover_rollback(lab):
    m=lab['manager']
    with m.locked():
        old,new=prepared(lab)
        assert m.active()[0] == old
        assert t.private_read(m.path(old)/'original-runtime.json') == lab['runtime_path'].read_bytes()
        assert t.private_read(m.path(old)/'original-plan.json') == lab['plan_path'].read_bytes()
        assert t.private_read(m.path(old)/lab['leaf'].name/'custody.enc') == lab['original']
        m.switch(new,lab['python'],lab['password'],authorize(m,'ACTIVATE',lab,name=new))
        assert m.active()[0] == new and m.recover(lab['python']) == new
        with pytest.raises(ReviewRefused): m.switch(old,lab['python'],lab['password'],'unapproved',rollback=True)
        m.switch(old,lab['python'],lab['password'],authorize(m,'ROLLBACK',lab,name=old),rollback=True)
        assert m.active()[0] == old
        assert {call.args[0]['root'] for call in lab['guest'].call_args_list} == {lab['old']['root'],lab['new']['root']}


@linux
@pytest.mark.parametrize('mutation',['selector_missing','selector_bad','ciphertext','contract','source','hardlink','symlink','mode','owner'])
def test_actual_mixed_or_unsafe_artifacts_refuse(lab,mutation):
    m=lab['manager']; old=enrolled(lab); path=m.path(old)
    if mutation == 'selector_missing': (m.root/'active.json').unlink()
    elif mutation == 'selector_bad': (m.root/'active.json').write_bytes(b'{}')
    elif mutation == 'ciphertext': (path/lab['leaf'].name/'custody.enc').write_bytes(b'tampered')
    elif mutation == 'contract': (path/'evote-local-runtime.json').write_bytes(b'{}')
    elif mutation == 'source':
        bad=deepcopy(lab['old']); bad['files']['backend/main.py']='0'*64
        with pytest.raises(ReviewRefused): t.probe(bad,lab['python'],'validate',lab['plan_path'])
        return
    else:
        target=path/'evote-local-demo-plan.json'
        if mutation == 'hardlink': os.link(target,path/'alias')
        elif mutation == 'symlink': target.unlink(); target.symlink_to(lab['plan_path'])
        elif mutation == 'mode': target.chmod(0o666)
        elif mutation == 'owner': os.chown(target,65534,65534)
    with pytest.raises((ReviewRefused,OSError)): m.active()


@linux
@pytest.mark.parametrize('point',range(1,19))
def test_preparation_fsync_failure_never_changes_selection(lab,monkeypatch,point):
    m=lab['manager']; old=enrolled(lab)
    confirmation=authorize(m,'PREPARE',lab,release=lab['new'])
    real=os.fsync; count=0
    def fail(fd):
        nonlocal count
        count+=1
        if count == point: raise OSError(errno.ENOSPC,'synthetic filesystem fault')
        return real(fd)
    with monkeypatch.context() as patch:
        patch.setattr(os,'fsync',fail)
        with pytest.raises(OSError): m.prepare(lab['new'],lab['python'],lab['password'],confirmation)
    assert m.active()[0] == old


@linux
@pytest.mark.parametrize('boundary',['before_replace','after_replace','audit'])
def test_selector_commit_recovery_does_not_rewrap(lab,monkeypatch,boundary):
    m=lab['manager']; old,new=prepared(lab)
    confirmation=authorize(m,'ACTIVATE',lab,name=new)
    real=os.replace
    def replace(*args,**kwargs):
        if boundary == 'before_replace': raise OSError('synthetic interruption')
        real(*args,**kwargs)
        raise OSError('synthetic interruption')
    with monkeypatch.context() as patch:
        if boundary == 'audit': patch.setattr(m,'audit',Mock(side_effect=OSError('synthetic interruption')))
        else: patch.setattr(os,'replace',replace)
        with pytest.raises(OSError): m.switch(new,lab['python'],lab['password'],confirmation)
    monkeypatch.setattr(t,'seal',Mock(side_effect=AssertionError('Recovery must not rewrap')))
    assert m.recover(lab['python']) == (old if boundary == 'before_replace' else new)


@linux
def test_real_gate_and_existing_controller_lock(lab):
    import subprocess
    m=lab['manager']
    # Explicit resolution from OUTSIDE the repository, handshake before lock,
    # exact contention status, and an unlocked positive control.
    source=str(Path(t.__file__).resolve().parents[1])
    code='''import sys,errno
sys.path.insert(0,sys.argv[1])
from deployment.local_runtime_transition import Generations
m=Generations(*sys.argv[2:]); print("INITIALIZED",flush=True)
try:
 with m.locked(): print("ACQUIRED",flush=True)
except BlockingIOError as error:
 assert error.errno==errno.EAGAIN
 print("LOCK_BUSY:"+str(error.errno),flush=True); sys.exit(73)
'''
    command=[str(lab['python']),'-I','-B','-c',code,source,str(m.root),str(m.registry)]
    with m.locked(controller=False):
        result=subprocess.run(command,cwd=lab['root'],capture_output=True)
        assert result.returncode == 73 and result.stdout == b'INITIALIZED\nLOCK_BUSY:11\n' and not result.stderr
    result=subprocess.run(command,cwd=lab['root'],capture_output=True)
    assert result.returncode == 0 and result.stdout == b'INITIALIZED\nACQUIRED\n' and not result.stderr
    fd=t.controller_lock(m.registry)
    try:
        with pytest.raises(BlockingIOError):
            with m.locked(): pass
    finally: os.close(fd)


@linux
def test_wrong_passphrase_and_tampered_custody_do_not_stage(lab):
    m=lab['manager']; old=enrolled(lab)
    confirmation=authorize(m,'PREPARE',lab,release=lab['new'])
    before=set(m.root.iterdir())
    with pytest.raises(ReviewRefused): m.prepare(lab['new'],lab['python'],SecretStr('wrong-test-passphrase'),confirmation)
    assert set(m.root.iterdir()) == before and m.active()[0] == old


@linux
@pytest.mark.parametrize('boundary',['stage','selector','journal'])
def test_process_kill_keeps_a_matched_selected_generation(lab,monkeypatch,boundary):
    import signal
    m=lab['manager']; old,new=prepared(lab)
    activate=authorize(m,'ACTIVATE',lab,name=new)
    prepare=authorize(m,'PREPARE',lab,release=lab['new'])
    child=os.fork()
    if child == 0:
        try:
            def stopped(): os.kill(os.getpid(),signal.SIGSTOP)
            if boundary == 'stage':
                real=m.write
                def write(*args,**kwargs): real(*args,**kwargs); stopped()
                m.write=write
            elif boundary == 'selector':
                real=os.replace
                def replace(*args,**kwargs): real(*args,**kwargs); stopped()
                os.replace=replace
            else: m.audit=lambda *args,**kwargs:stopped()
            with m.locked():
                if boundary == 'stage': m.prepare(lab['new'],lab['python'],lab['password'],prepare)
                else: m.switch(new,lab['python'],lab['password'],activate)
        finally: os._exit(3)
    waited,status=os.waitpid(child,os.WUNTRACED)
    assert waited == child and os.WIFSTOPPED(status)
    os.kill(child,signal.SIGKILL); os.waitpid(child,0)  # Only this stopped synthetic child.
    with m.locked():
        monkeypatch.setattr(t,'seal',Mock(side_effect=AssertionError('No automatic rewrap')))
        assert m.recover(lab['python']) == (old if boundary == 'stage' else new)


@linux
def test_gate_covers_selection_start_and_interrupted_child_lifetime(lab):
    import signal
    import select
    m=lab['manager']; read_fd,write_fd=os.pipe()
    child=os.fork()
    if child == 0:
        try:
            os.close(read_fd); os.dup2(write_fd,1)
            with m.locked(controller=False):
                command=[str(lab['python']),'-c',
                    'import signal,time; signal.signal(signal.SIGINT,lambda *a:time.sleep(0.5)); print("CHILD_READY",flush=True); time.sleep(1)']
                t.managed_child(command,lab['root'])
        finally: os._exit(0)
    os.close(write_fd)
    try:
        assert select.select([read_fd],[],[],10)[0]
        assert os.read(read_fd,64).strip() == b'CHILD_READY'
        os.kill(child,signal.SIGINT)
        with pytest.raises(BlockingIOError):
            with m.locked(): pass
    finally: os.close(read_fd); os.waitpid(child,0)
    with m.locked(): pass


@linux
def test_bounded_inputs_and_secret_safe_cli(lab):
    import subprocess
    m=lab['manager']
    with pytest.raises(ReviewRefused): m.write(m.root/'oversized',b'x'*(t.LIMIT+1))
    assert not (m.root/'oversized').exists()
    result=subprocess.run([str(lab['python']),str(Path(lab['new']['root'])/'scripts/local_demo_transition.py'),
        'PRIVATE_CANARY_DO_NOT_ECHO'],capture_output=True)
    assert result.returncode == 2 and b'PRIVATE_CANARY_DO_NOT_ECHO' not in result.stdout+result.stderr
    assert result.stderr == b'REFUSED transition\n'


@linux
def test_managed_session_retains_tty_and_non_echo_prompt(lab):
    import pty
    import select
    import time
    master,slave=pty.openpty()
    child=os.fork()
    if child == 0:
        try:
            os.close(master)
            for fd in (0,1,2): os.dup2(slave,fd)
            script='import sys,getpass; assert sys.stdin.isatty(); p=getpass.getpass("SYNTHETIC_PROMPT: "); assert p=="test-prompt-canary"; print("PROMPT_OK",flush=True)'
            code=t.managed_child([str(lab['python']),'-c',script],lab['root'])
        finally: os._exit(code if 'code' in locals() else 3)
    os.close(slave); output=b''; sent=False; deadline=time.monotonic()+10
    try:
        while time.monotonic() < deadline:
            if select.select([master],[],[],0.2)[0]:
                try: part=os.read(master,2048)
                except OSError: break
                if not part: break
                output+=part
                if b'SYNTHETIC_PROMPT: ' in output and not sent:
                    os.write(master,b'test-prompt-canary\n'); sent=True
                if b'PROMPT_OK' in output: break
        assert b'PROMPT_OK' in output and b'test-prompt-canary' not in output
        assert b'GetPassWarning' not in output
    finally:
        os.close(master); _,status=os.waitpid(child,0)
    assert os.waitstatus_to_exitcode(status) == 0


@linux
def test_partial_ciphertext_write_enospc_preserves_old_selection(lab,monkeypatch):
    m=lab['manager']; old=enrolled(lab)
    confirmation=authorize(m,'PREPARE',lab,release=lab['new'])
    original_write=m.write
    def partial(path,raw):
        if Path(path).name == 'custody.enc':
            original_write(path,raw[:32])
            raise OSError(errno.ENOSPC,'synthetic partial write')
        return original_write(path,raw)
    with monkeypatch.context() as patch:
        patch.setattr(m,'write',partial)
        with pytest.raises(OSError): m.prepare(lab['new'],lab['python'],lab['password'],confirmation)
    assert m.active()[0] == old


@linux
def test_controller_inherits_gate_after_launcher_is_killed(lab):
    import signal
    import select
    m=lab['manager']; read_fd,write_fd=os.pipe()
    launcher=os.fork()
    if launcher == 0:
        try:
            os.close(read_fd); os.dup2(write_fd,1)
            with m.locked(controller=False) as gate_fd:
                command=[str(lab['python']),'-c','import os,time; print(os.getpid(),flush=True); time.sleep(2)']
                t.managed_child(command,lab['root'],gate_fd=gate_fd)
        finally: os._exit(0)
    os.close(write_fd)
    try:
        assert select.select([read_fd],[],[],10)[0]
        controller=int(os.read(read_fd,32).strip())
        pidfd=os.pidfd_open(controller)
        os.kill(launcher,signal.SIGKILL); os.waitpid(launcher,0)  # Synthetic owned launcher only.
        with pytest.raises(BlockingIOError):
            with m.locked(): pass
        assert select.select([pidfd],[],[],10)[0]
        os.close(pidfd)
        with m.locked(): pass
    finally: os.close(read_fd)


@linux
def test_real_source_validators_reject_cross_paired_plans(lab):
    with pytest.raises(ReviewRefused): t.probe(lab['new'],lab['python'],'validate',lab['plan_path'])
    candidate=t.probe(lab['new'],lab['python'],'build',identifiers=lab['plan']['identifiers'])
    folder=lab['root']/'candidate'; folder.mkdir(mode=0o700)
    path=folder/'evote-local-demo-plan.json'; path.write_bytes(canonical(candidate)); path.chmod(0o600)
    with pytest.raises(ReviewRefused): t.probe(lab['old'],lab['python'],'validate',path)


@linux
def test_directory_nofollow_and_store_inode_replacement(lab):
    m=lab['manager']; alias=lab['root']/'alias'; alias.symlink_to(m.root,target_is_directory=True)
    with pytest.raises(OSError): t.directory(alias,private=True)
    original=m.root.with_name('retained-store')
    m.root.rename(original); m.root.mkdir(mode=0o700)
    try:
        with pytest.raises(ReviewRefused): m.ensure_root()
    finally: m.root.rmdir(); original.rename(m.root)


@linux
def test_quiescence_rejects_idle_unknown_service_uid_process(lab):
    import signal
    import select
    import time
    read_fd,write_fd=os.pipe(); child=os.fork()
    if child == 0:
        try:
            os.close(read_fd); os.setgroups([]); os.setgid(62000); os.setuid(62000)
            os.write(write_fd,b'IDLE'); time.sleep(5)
        finally: os._exit(0)
    os.close(write_fd)
    try:
        assert select.select([read_fd],[],[],5)[0] and os.read(read_fd,4) == b'IDLE'
        with pytest.raises(ReviewRefused): t.quiescent(json.loads(lab['runtime_path'].read_text()))
    finally:
        os.close(read_fd); os.kill(child,signal.SIGTERM); os.waitpid(child,0)


@linux
def test_original_bom_plan_is_enrolled_byte_exact(lab):
    original=b'\xef\xbb\xbf'+lab['plan_path'].read_bytes()
    lab['plan_path'].write_bytes(original)
    old=enrolled(lab); m=lab['manager']
    assert t.private_read(m.path(old)/'original-plan.json') == original
    assert m.active()[0] == old


@linux
def test_actual_launch_selection_and_start_are_inside_shared_gate(lab,monkeypatch):
    import select
    m=lab['manager']; old=enrolled(lab); read_fd,write_fd=os.pipe()
    # This existing test proves selection/lock lifetime, not Docker/guest
    # isolation. Those new admission checks have separate positive/negative
    # coverage; retain real source, file, process and inherited-gate behavior.
    monkeypatch.setattr(m,'boundary',lambda *a,**k:{'synthetic':'lock fixture'})
    monkeypatch.setattr(t,'runtime_isolation',lambda *a,**k:None)
    child=os.fork()
    if child == 0:
        try:
            os.close(read_fd); os.dup2(write_fd,1)
            real=t.managed_child
            def controller_standin(command,cwd,*,gate_fd):
                assert command[:3] == [str(lab['python']),'-I','-B']
                assert command[3] == str(Path(lab['old']['root'])/'scripts/local_demo_runtime.py')
                assert cwd == lab['old']['root']
                return real([str(lab['python']),'-c','import time; print("STARTED",flush=True); time.sleep(1)'],cwd,gate_fd=gate_fd)
            t.managed_child=controller_standin
            with m.locked(controller=False) as gate_fd: m.launch(lab['python'],gate_fd)
        finally: os._exit(0)
    os.close(write_fd)
    try:
        assert select.select([read_fd],[],[],30)[0]
        assert os.read(read_fd,64).strip() == b'STARTED'
        with pytest.raises(BlockingIOError):
            with m.locked(): m.active()
    finally: os.close(read_fd); _,status=os.waitpid(child,0)
    assert os.waitstatus_to_exitcode(status) == 0
    with m.locked(): assert m.active()[0] == old
