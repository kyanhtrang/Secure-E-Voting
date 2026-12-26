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


@pytest.mark.parametrize('change',['gid','other_account','relay','approval','binary','plan_binding','bool_uid'])
def test_identity_only_exact_delta(change):
    old=dict(accounts={'voting':[999,988],'admin':[996,987]},relay_accounts={'ra':[984,978]},
        approval={'plan_digest':'same','boot_id':'same'},custody_directory='old',python='fixed')
    new=deepcopy(old);new['accounts']['voting'][0]=30050;new['custody_directory']='new'
    t.identity_only(old,new,'new',999,30050,988)
    if change=='gid':new['accounts']['voting'][1]=989
    elif change=='other_account':new['accounts']['admin'][0]=30051
    elif change=='relay':new['relay_accounts']['ra'][0]=30051
    elif change=='approval':new['approval']['boot_id']='changed'
    elif change=='binary':new['python']='changed'
    elif change=='plan_binding':new['approval']['plan_digest']='changed'
    else:new['accounts']['voting'][0]=True
    with pytest.raises(ReviewRefused):t.identity_only(old,new,'new',999,30050,988)


@pytest.mark.parametrize('raw',['0 100000 65536','0 0 4294967295'])
def test_identity_mapping_direction(raw):
    base=100000 if '100000' in raw else 0
    assert t.map_identity(raw,999)==base+999 and t.map_identity(raw,101)==base+101


@pytest.mark.parametrize('raw',['','0 0 100','0 1 1000\n500 2000 1000','0 1 1000\n2000 500 1000','0 0 0','bad','0 -1 65536'])
def test_identity_mapping_incomplete_or_ambiguous(raw):
    with pytest.raises((ReviewRefused,ValueError)):t.map_identity(raw,999)


@pytest.mark.parametrize('collision',['none','uid','gid','supplement'])
def test_runtime_mapped_identity_separation(monkeypatch,collision):
    runtime={'accounts':{'voting':[30050,988]}}
    accounts={'voting':[30050,988,'/nonexistent','/usr/sbin/nologin',[]]}
    monkeypatch.setattr(t,'identity_accounts',lambda _: (accounts,[],[]))
    sample=dict(start=1,uids=[100999]*4,gids=[200999]*4,groups=[200101,200999],
        maps=['0 100000 65536','0 200000 65536'],namespaces=[1,2])
    monkeypatch.setattr(t,'process_identity',lambda _:deepcopy(sample))
    boundary=dict(containers={k:dict(id=k,pid=123,running=True,userns='',volume='/safe',image_paths=[],started='fixed',network='fixed',volume_identity={},image_id='fixed') for k in ('ra','voting')},daemon=[],docker_root='/safe')
    if collision=='uid':accounts['voting'][0]=100999
    elif collision=='gid':accounts['voting'][1]=200999
    elif collision=='supplement':accounts['voting'][1]=200101
    if collision=='none':t.runtime_isolation(runtime,boundary,live=True)
    else:
        with pytest.raises(ReviewRefused):t.runtime_isolation(runtime,boundary,live=True)


@pytest.fixture
def uid_lab(lab,monkeypatch):
    """Real generations/crypto/files; explicit synthetic host/VM evidence."""
    return configure_uid_lab(lab,monkeypatch,enrolled(lab))


def configure_uid_lab(data,monkeypatch,original):
    manager=data['manager'];data['original_generation']=original
    runtime=json.loads(data['runtime_path'].read_bytes());old,gid=runtime['accounts']['voting']
    state={'uid':old,'gid':gid,'corrupt':False};data['uid_state']=state;data['new_uid']=30050
    review=data['root']/'inputs/identity-review.json';review.write_bytes(b'{}');review.chmod(0o600);data['identity_review']=review
    monkeypatch.setattr(manager,'boundary',lambda *a,**k:{'verified':'synthetic boundary'})
    def evidence(value,boundary,new_uid,old_uid,review,store):
        if value['accounts']['voting']!=[state['uid'],state['gid']] or state['corrupt']:raise ReviewRefused('IDENTITY')
        pairs=dict(value['accounts']);pairs.update({'relay_'+k:v for k,v in value['relay_accounts'].items()})
        accounts={k:[*v,'/nonexistent','/usr/sbin/nologin',[]] for k,v in pairs.items()}
        return dict(approval=value['approval'],review='a'*64,accounts=accounts,nss={k:'f'*64 for k in ('group','gshadow','shadow','subuid','subgid','nsswitch.conf')},
            passwd=[['evote_voting','x',str(state['uid']),str(gid),'','/nonexistent','/usr/sbin/nologin']],passwd_meta=[0,0,0o644,t.digest(b'')],
            filesystem='b'*64,mounts='c'*64,procedure='d'*64,boundary='e'*64)
    monkeypatch.setattr(t,'identity_evidence',evidence)
    original=t.read
    metadata=t.nss_file_metadata
    monkeypatch.setattr(t,'nss_file_metadata',lambda path:[0,0,0o644,t.digest(b'')] if str(path)=='/etc/passwd-' else metadata(path))
    monkeypatch.setattr(t,'read',lambda path,*a,**k:(':'.join(['evote_voting','x',str(old),str(gid),'','/nonexistent','/usr/sbin/nologin'])+'\n').encode()
        if str(path)=='/etc/passwd-' else original(path,*a,**k))
    return data


def uid_begin(data):
    manager=data['manager'];request,evidence=manager.identity_begin_request(data['python'],data['new_uid'],data['identity_review'])
    manager.identity_begin(data['python'],request,evidence,'IDENTITY_BEGIN '+t.digest(canonical(request)))
    return request


def uid_commit(data,request):
    data['uid_state']['uid']=request['new_uid']
    req,evidence=data['manager'].identity_commit_request(data['python'],request['transaction'])
    return data['manager'].identity_commit(data['python'],req,evidence,'IDENTITY_COMMIT '+t.digest(canonical(req)))


@linux
def test_identity_complete_chain_no_rewrap_and_legacy_rollback(lab,monkeypatch):
    data=lab;manager=data['manager'];runtime=json.loads(data['runtime_path'].read_bytes())
    data['current_boot']['id']=str(uuid4())
    review=runtime['approval']['host_review']
    confirmation=authorize(manager,'ENROLL_STALE',data,release=data['old'],plan_path=data['plan_path'],runtime_path=data['runtime_path'],host_review=review)
    stale=manager.enroll(data['old'],data['plan_path'],data['runtime_path'],data['python'],data['password'],confirmation,stale=True,host_review=review)
    request=manager.boot_request(data['python'],target=stale,host_review=review)
    original=manager.reapprove_boot(data['python'],request,'REAPPROVE_BOOT '+t.digest(canonical(request)))
    data=configure_uid_lab(data,monkeypatch,original)
    plan_before=t.private_read(manager.path(original)/'evote-local-demo-plan.json')
    with monkeypatch.context() as m:
        m.setattr(t,'seal',Mock(side_effect=AssertionError('identity must not seal')))
        m.setattr(t,'unseal',Mock(side_effect=AssertionError('identity must not decrypt')))
        with manager.locked(identity_transaction=True):
            request=uid_begin(data);name=uid_commit(data,request)
    manager.identity_gate();assert manager.active()[0]==name
    descriptor=manager.check(name);assert descriptor['schema']==2 and descriptor['identity']['origin']==original
    assert t.private_read(manager.path(name)/'evote-local-demo-plan.json')==plan_before
    runtime=json.loads(t.private_read(manager.path(name)/'evote-local-runtime.json'))
    assert t.private_read(Path(runtime['custody_directory'])/'custody.enc')==data['original']
    with pytest.raises(ReviewRefused):manager.select(original)
    confirmation=authorize(manager,'PREPARE',data,release=data['new'])
    candidate=manager.prepare(data['new'],data['python'],data['password'],confirmation)
    manager.switch(candidate,data['python'],data['password'],authorize(manager,'ACTIVATE',data,name=candidate))
    assert manager.check(candidate)['parent']==name
    data['current_boot']['id']=str(uuid4())
    req=manager.boot_request(data['python'],host_review=runtime['approval']['host_review'])
    manager.reapprove_boot(data['python'],req,'REAPPROVE_BOOT '+t.digest(canonical(req)))
    req=manager.boot_request(data['python'],target=name,host_review=runtime['approval']['host_review'])
    target=manager.reapprove_boot(data['python'],req,'REAPPROVE_BOOT '+t.digest(canonical(req)))
    manager.switch(target,data['python'],data['password'],authorize(manager,'ROLLBACK',data,name=target),rollback=True)
    assert manager.check(target)['release']==data['old']
    assert json.loads(t.private_read(manager.path(target)/'evote-local-runtime.json'))['accounts']==runtime['accounts']


@linux
@pytest.mark.parametrize('phase',['no_change','partial_gid','resources','boot','unknown_intent'])
def test_identity_pending_refuses_unsafe_states(uid_lab,phase):
    data=uid_lab;manager=data['manager'];request=uid_begin(data)
    if phase=='partial_gid':data['uid_state']['uid']=data['new_uid'];data['uid_state']['gid']+=1
    elif phase=='resources':data['uid_state']['uid']=data['new_uid'];data['uid_state']['corrupt']=True
    elif phase=='boot':data['current_boot']['id']=str(uuid4())
    elif phase=='unknown_intent':
        path=manager.root/'identity-intent.json';value=json.loads(path.read_bytes());value['unknown']=True;path.write_bytes(canonical(value))
    with pytest.raises(ReviewRefused):manager.identity_commit_request(data['python'],request['transaction'])
    with pytest.raises(ReviewRefused):manager.identity_gate()
    with pytest.raises(ReviewRefused):
        with manager.locked():pass


@linux
@pytest.mark.parametrize('phase',['intent','host','generation','selector','audit','complete'])
def test_identity_filesystem_faults_preserve_barrier(uid_lab,monkeypatch,phase):
    data=uid_lab;manager=data['manager'];write=manager.write
    if phase=='intent':
        monkeypatch.setattr(manager,'write',lambda path,raw:(_ for _ in ()).throw(OSError(errno.ENOSPC,'synthetic disk full')))
        with pytest.raises(OSError):uid_begin(data)
        assert not (manager.root/'identity-intent.json').exists();return
    request=uid_begin(data);data['uid_state']['uid']=data['new_uid']
    req,evidence=manager.identity_commit_request(data['python'],request['transaction'])
    def fail(path,raw):
        name=Path(path).name
        if (phase=='host' and name=='identity-host.json') or (phase=='generation' and name=='base-runtime.json') or (phase=='audit' and name=='identity-audit.json') or (phase=='complete' and name=='identity-complete.json'):
            raise OSError(errno.ENOSPC,'synthetic disk full')
        return write(path,raw)
    monkeypatch.setattr(manager,'write',fail)
    if phase=='selector':monkeypatch.setattr(t.os,'replace',Mock(side_effect=OSError(errno.EIO,'synthetic replace fault')))
    with pytest.raises(OSError):manager.identity_commit(data['python'],req,evidence,'IDENTITY_COMMIT '+t.digest(canonical(req)))
    with pytest.raises(ReviewRefused):manager.identity_gate()


@linux
@pytest.mark.parametrize('action',['start-containers','stop-containers','run','bootstrap-ra','create-containers'])
def test_managed_lifecycle_fixed_delegation_and_no_launch_guard_on_stop(uid_lab,monkeypatch,action):
    data=uid_lab;manager=data['manager'];calls=[]
    monkeypatch.setattr(t,'identity_accounts',lambda value: ({},[],[]))
    monkeypatch.setattr(t,'runtime_isolation',Mock(side_effect=ReviewRefused('OWNERSHIP')))
    monkeypatch.setattr(t,'managed_child',lambda command,cwd,**kw:calls.append((command,cwd,kw)) or 0)
    if action not in {'start-containers','stop-containers'}:
        with pytest.raises(ReviewRefused):manager.launch(data['python'],123,action)
        assert not calls
    else:
        assert manager.launch(data['python'],123,action)==0
        assert calls[0][0][4]==action and calls[0][2]['gate_fd']==123
        assert calls[0][0][3]==str(Path(data['old']['root'])/'scripts/local_demo_runtime.py')
        selected=manager.path(manager.active()[0])
        assert calls[0][0][5:]==['--public-plan',str(selected/'evote-local-demo-plan.json'),'--public-runtime',str(selected/'evote-local-runtime.json')]
        assert calls[0][1]==data['old']['root']


@linux
def test_database_start_then_refused_run_still_has_managed_stop(uid_lab,monkeypatch):
    data=uid_lab;manager=data['manager'];commands=[]
    before=manager.check(manager.active()[0])
    monkeypatch.setattr(t,'identity_accounts',lambda _: ({},[],[]))
    monkeypatch.setattr(t,'runtime_isolation',Mock(side_effect=ReviewRefused('OWNERSHIP')))
    monkeypatch.setattr(t,'managed_child',lambda command,cwd,**kw:commands.append(command[4]) or 0)
    assert manager.launch(data['python'],123,'start-containers')==0
    with pytest.raises(ReviewRefused):manager.launch(data['python'],123,'run')
    assert manager.launch(data['python'],123,'stop-containers')==0
    assert commands==['start-containers','stop-containers']
    assert manager.check(manager.active()[0])==before


@pytest.mark.parametrize('running',[False,True])
def test_runtime_requires_live_pair_before_process_observation(monkeypatch,running):
    monkeypatch.setattr(t,'process_identity',Mock(side_effect=ReviewRefused('IDENTITY')))
    value=dict(id='fixture',pid=123,running=running,userns='',volume='/safe',image_paths=[],started='fixed',network='fixed',volume_identity={},image_id='fixed')
    boundary=dict(containers={'ra':value,'voting':value},daemon=[],docker_root='/safe')
    with pytest.raises(ReviewRefused) as caught:t.database_identity(boundary,live=True)
    assert caught.value.code==('IDENTITY' if running else 'LIFECYCLE')
    assert t.process_identity.call_count==(1 if running else 0)


@linux
def test_partial_database_child_failure_is_not_reclassified_or_cleaned(uid_lab,monkeypatch):
    data=uid_lab;manager=data['manager'];old=manager.active()[0];before=manager.check(old)
    monkeypatch.setattr(t,'identity_accounts',lambda _: ({},[],[]))
    child=Mock(return_value=2);monkeypatch.setattr(t,'managed_child',child)
    assert manager.launch(data['python'],123,'start-containers')==2
    assert manager.active()[0]==old and manager.check(old)==before and child.call_count==1


@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0,reason='Disposable Linux account-tool root fixture')
def test_native_usermod_uid_only_and_home_side_effect(tmp_path):
    import subprocess
    for home in ('/nonexistent','/home/fixture'):
        root=tmp_path/('absent' if home=='/nonexistent' else 'present');etc=root/'etc';etc.mkdir(parents=True)
        passwd='root:x:0:0::/root:/bin/sh\nevote_voting:x:62000:988::'+home+':/usr/sbin/nologin\n'
        (etc/'passwd').write_text(passwd);(etc/'group').write_text('root:x:0:\nevote_voting:x:988:\n')
        (etc/'shadow').write_text('root:!:0:0:99999:7:::\nevote_voting:!:0:0:99999:7:::\n')
        (etc/'gshadow').write_text('root:!::\nevote_voting:!::\n')
        (etc/'shadow').chmod(0o600);(etc/'gshadow').chmod(0o600)
        (etc/'subuid').write_text('');(etc/'subgid').write_text('');(etc/'nsswitch.conf').write_text('passwd: files\ngroup: files\nshadow: files\n')
        before={n:(etc/n).read_bytes() for n in ('group','shadow','gshadow','subuid','subgid')}
        if home!='/nonexistent':
            folder=root/home.lstrip('/');folder.mkdir(parents=True);file=folder/'owned';file.write_bytes(b'synthetic');os.chown(folder,62000,988);os.chown(file,62000,988)
        result=subprocess.run(['/usr/sbin/usermod','--root',str(root),'--uid','30050','evote_voting'],capture_output=True)
        assert result.returncode==0
        assert (etc/'passwd').read_text()==passwd.replace(':62000:',':30050:')
        assert (etc/'passwd-').read_text()==passwd
        assert all((etc/n).read_bytes()==raw for n,raw in before.items())
        if home!='/nonexistent':assert file.stat().st_uid==30050  # Why production refuses a present home.


@linux
@pytest.mark.parametrize('failure',['none','uid_file','acl','saved_uid','supplementary','subuid','namespace','inaccessible','incomplete','mount_changed','tool'])
def test_identity_resource_collector_fail_closed(lab,monkeypatch,failure):
    from types import SimpleNamespace as NS
    import pwd,grp,struct
    runtime=json.loads(lab['runtime_path'].read_bytes());old,gid=runtime['accounts']['voting'];new=30050
    audit=lab['root']/'audit';audit.mkdir();file=audit/'public';file.write_bytes(b'no private data')
    mounts=b'1 0 0:1 / / rw - ext4 /dev/fixture rw\n';tool=b'isolated-tool'
    procedure=t.digest(canonical(dict(version=1,binary=t.digest(tool),argv=['/usr/sbin/usermod','--uid',str(new),'evote_voting'])))
    review=dict(ack=t.IDENTITY_REVIEW,mounts=t.digest(mounts),procedure=procedure,scope=['local-nss','all-visible-filesystem-metadata-acls','proc-identities','systemd-cron','no-opaque-account-resources'])
    path=lab['root']/'inputs/review.json';path.write_bytes(canonical(review));path.chmod(0o600)
    accounts={k:[*v,'/nonexistent','/usr/sbin/nologin',[]] for k,v in runtime['accounts'].items()}
    entry=NS(pw_uid=old,pw_name='evote_voting')
    monkeypatch.setattr(t,'identity_accounts',lambda _: (accounts,[entry],[]))
    monkeypatch.setattr(t,'database_identity',lambda *a,**k:({0,999},{0,101,999},[]))
    monkeypatch.setattr(t,'systemd_identity_snapshot',lambda *a:'s'*64)
    original=t.bounded_bytes;calls=[0]
    original_exists=Path.exists
    monkeypatch.setattr(Path,'exists',lambda p:False if str(p) in {'/var/log/lastlog','/var/log/faillog','/run/faillock/evote_voting','/var/lib/faillock/evote_voting','/run/nscd/socket','/var/cache/nscd/passwd','/var/db/nscd/passwd','/var/lib/AccountsService/users/evote_voting'} else original_exists(p))
    passwd=(':'.join(['evote_voting','x',str(old),str(gid),'','/nonexistent','/usr/sbin/nologin'])+'\n').encode()
    def read(path,*a,**k):
        name=str(path)
        if name=='/proc/self/mountinfo':
            calls[0]+=1
            return mounts+(b'2 0 0:2 / /unsafe rw - unknown source rw\n' if failure=='mount_changed' and calls[0]>1 else b'')
        if name=='/usr/sbin/usermod':return b'changed' if failure=='tool' else tool
        if name=='/etc/nsswitch.conf':return b'passwd: files systemd\ngroup: files systemd\n'
        if name=='/etc/passwd':return passwd
        if name in {'/etc/subuid','/etc/subgid'}:return b'fixture:30000:1000\n' if failure=='subuid' else b''
        if name.startswith('/etc/'):return b'unchanged'
        return original(path,*a,**k)
    monkeypatch.setattr(t,'bounded_bytes',read)
    original_read=t.read
    monkeypatch.setattr(t,'read',lambda path,*a,**k:read(path,*a,**k) if str(path).startswith('/etc/') else original_read(path,*a,**k))
    original_iter=Path.iterdir
    monkeypatch.setattr(Path,'iterdir',lambda p:iter([NS(name='123')]) if str(p)=='/proc' else original_iter(p))
    sample=dict(uids=[0]*4,gids=[0]*4,groups=[],maps=['0 0 4294967295']*2)
    if failure=='saved_uid':sample['uids'][2]=new
    if failure=='supplementary':sample['groups']=[gid]
    if failure=='namespace':sample['maps'][0]='0 30000 65536'
    monkeypatch.setattr(t,'process_identity',lambda _:sample)
    def walk(*a,**kw):
        if failure=='incomplete':raise PermissionError('synthetic incomplete scope')
        yield str(audit),[],['public']
    monkeypatch.setattr(t.os,'walk',walk)
    if failure=='uid_file':os.chown(file,new,gid)
    if failure=='acl':
        raw=struct.pack('<I',2)+b''.join(struct.pack('<HHI',*r) for r in [(1,7,2**32-1),(2,4,new),(4,0,2**32-1),(16,4,2**32-1),(32,0,2**32-1)])
        os.setxattr(file,'system.posix_acl_access',raw)
    if failure=='inaccessible':monkeypatch.setattr(t.os,'getxattr',Mock(side_effect=PermissionError('synthetic inaccessible scope')))
    if failure=='none':assert t.identity_evidence(runtime,{},new,old,path,lab['manager'].root)['filesystem']
    else:
        with pytest.raises((ReviewRefused,OSError)):t.identity_evidence(runtime,{},new,old,path,lab['manager'].root)


@linux
@pytest.mark.parametrize('action',['run','start-containers','stop-containers'])
def test_lifecycle_inherited_gate_survives_launcher_death(uid_lab,monkeypatch,action):
    import ctypes,select,signal,subprocess
    data=uid_lab;manager=data['manager'];libc=ctypes.CDLL(None)
    previous=ctypes.c_int();assert libc.prctl(37,ctypes.byref(previous),0,0,0)==0
    assert libc.prctl(36,1,0,0,0)==0
    stop=data['root']/'controller-stop';pidfile=data['root']/'controller-pid'
    stub="import sys,os,time;sys.path.insert(0,sys.argv[1]);from pathlib import Path;from scripts.local_demo_runtime import controller_lock;fd=controller_lock(sys.argv[2]);Path(sys.argv[3]).write_text(str(os.getpid()));print('CONTROLLER_READY',flush=True)\nwhile not Path(sys.argv[4]).exists():time.sleep(.01)"
    payload=dict(source=str(Path(t.__file__).parents[1]),store=str(manager.root),registry=str(manager.registry),python=str(data['python']),action=action,stub=stub,pidfile=str(pidfile),stop=str(stop))
    config=data['root']/'lifecycle-test.json';config.write_bytes(canonical(payload));config.chmod(0o600)
    code="\n".join(["import sys,json", "from pathlib import Path", "p=json.loads(Path(sys.argv[2]).read_bytes());sys.path.insert(0,sys.argv[1])", "from deployment import local_runtime_transition as t", "t.guest_check=lambda *a:None", "t.identity_accounts=lambda *a:({},[],[])", "t.runtime_isolation=lambda *a,**k:None", "m=t.Generations(p['store'],p['registry']);m.boundary=lambda *a,**k:{'synthetic':True}", "original=t.managed_child", "def controller(command,cwd,*,gate_fd):", " assert command[4]==p['action'] and command[1:3]==['-I','-B']", " return original([p['python'],'-I','-B','-c',p['stub'],p['source'],p['registry'],p['pidfile'],p['stop']],cwd,gate_fd=gate_fd)", "t.managed_child=controller", "with m.locked(controller=False) as gate:m.launch(Path(p['python']),gate,p['action'])"])
    with manager.locked():pass
    launcher=subprocess.Popen([str(data['python']),'-I','-B','-c',code,payload['source'],str(config)],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    controller=None
    try:
        assert select.select([launcher.stdout],[],[],20)[0] and launcher.stdout.readline()==b'CONTROLLER_READY\n'
        controller=int(pidfile.read_text())
        for identity_transaction in (False,True):
            with pytest.raises(BlockingIOError):
                with manager.locked(identity_transaction=identity_transaction):pass
        launcher.kill();assert launcher.wait(timeout=15)==-signal.SIGKILL
        for identity_transaction in (False,True):
            with pytest.raises(BlockingIOError):
                with manager.locked(identity_transaction=identity_transaction):pass
        stop.touch();os.waitpid(controller,0);controller=None
        with manager.locked():pass
    finally:
        stop.touch();launcher.stdout.close()
        if launcher.poll() is None:launcher.wait(timeout=15)
        if controller is not None:os.waitpid(controller,0)
        assert libc.prctl(36,previous.value,0,0,0)==0


def spawn_identity_actor(data,native=None):
    import subprocess
    manager=data['manager'];request,evidence=manager.identity_begin_request(data['python'],data['new_uid'],data['identity_review'])
    payload=dict(store=str(manager.root),registry=str(manager.registry),request=request,evidence=evidence,python=str(data['python']),native=None if native is None else str(native))
    config=data['root']/'identity-actor.json';config.write_bytes(canonical(payload));config.chmod(0o600)
    code="\n".join(["import sys,json,time,subprocess", "from pathlib import Path", "sys.path.insert(0,sys.argv[1]);p=json.loads(Path(sys.argv[2]).read_bytes())", "from deployment import local_runtime_transition as t", "t.guest_check=lambda *a:None", "t.identity_evidence=lambda *a:p['evidence']", "m=t.Generations(p['store'],p['registry']);m.boundary=lambda *a,**k:{'verified':'synthetic boundary'}", "with m.locked(identity_transaction=True):", " m.identity_begin(Path(p['python']),p['request'],p['evidence'],'IDENTITY_BEGIN '+t.digest(t.canonical(p['request'])))", " if p['native']:", "  assert Path(p['native']).is_relative_to(Path(p['store']).parent)", "  result=subprocess.run(['/usr/sbin/usermod','--root',p['native'],'--uid',str(p['request']['new_uid']),'evote_voting'],capture_output=True)", "  assert result.returncode==0", " print('ACCOUNT_CHANGED' if p['native'] else 'BARRIER_DURABLE',flush=True)", " time.sleep(300)"])
    return subprocess.Popen([str(data['python']),'-I','-B','-c',code,str(Path(t.__file__).parents[1]),str(config)],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)


@linux
def test_identity_barrier_survives_actual_coordinator_termination(uid_lab):
    import signal,select
    manager=uid_lab['manager'];child=spawn_identity_actor(uid_lab)
    try:
        assert select.select([child.stdout],[],[],20)[0] and child.stdout.readline()==b'BARRIER_DURABLE\n'
        child.kill();assert child.wait(timeout=15)==-signal.SIGKILL
        with pytest.raises(ReviewRefused):
            with manager.locked():pass
        assert (manager.root/'identity-intent.json').exists()
    finally:
        if child.poll() is None:child.kill();child.wait(timeout=15)
        child.stdout.close()


@linux
def test_identity_barrier_after_native_account_change_and_termination(uid_lab):
    import subprocess,signal,select
    data=uid_lab;manager=data['manager'];runtime=json.loads(data['runtime_path'].read_bytes());old,gid=runtime['accounts']['voting']
    root=data['root']/'native-account';etc=root/'etc';etc.mkdir(parents=True)
    passwd='root:x:0:0::/root:/bin/sh\nevote_voting:x:'+str(old)+':'+str(gid)+'::/nonexistent:/usr/sbin/nologin\n'
    (etc/'passwd').write_text(passwd);(etc/'group').write_text('root:x:0:\nevote_voting:x:'+str(gid)+':\n')
    (etc/'shadow').write_text('root:!:0:0:99999:7:::\nevote_voting:!:0:0:99999:7:::\n');(etc/'shadow').chmod(0o600)
    (etc/'gshadow').write_text('root:!::\nevote_voting:!::\n');(etc/'gshadow').chmod(0o600)
    (etc/'subuid').write_text('');(etc/'subgid').write_text('');(etc/'nsswitch.conf').write_text('passwd: files\ngroup: files\nshadow: files\n')
    before={n:(etc/n).read_bytes() for n in ('group','gshadow','shadow','subuid','subgid')}
    child=spawn_identity_actor(data,root)
    try:
        assert select.select([child.stdout],[],[],20)[0] and child.stdout.readline()==b'ACCOUNT_CHANGED\n'
        child.kill();assert child.wait(timeout=15)==-signal.SIGKILL
        assert (etc/'passwd').read_text()==passwd.replace(':'+str(old)+':',':'+str(data['new_uid'])+':')
        assert all((etc/n).read_bytes()==raw for n,raw in before.items())
        with pytest.raises(ReviewRefused):
            with manager.locked():pass
        assert (manager.root/'identity-intent.json').exists()
    finally:
        if child.poll() is None:child.kill();child.wait(timeout=15)
        child.stdout.close()


@linux
def test_identity_explicit_prechange_resume(uid_lab):
    data=uid_lab;manager=data['manager'];begin=uid_begin(data)
    request=manager.identity_resume_request(data['python'],begin['transaction'])
    with pytest.raises(ReviewRefused):manager.identity_resume(data['python'],request,'wrong')
    manager.identity_resume(data['python'],request,'IDENTITY_RESUME '+t.digest(canonical(request)))
    assert (manager.root/'identity-intent.json').exists()
    assert (manager.root/('identity-resume-'+request['nonce']+'.json')).exists()
    with pytest.raises(ReviewRefused):manager.identity_gate()
    uid_commit(data,begin);manager.identity_gate()


@linux
def test_registry_barrier_cannot_be_hidden_with_another_store(uid_lab):
    data=uid_lab;manager=data['manager'];uid_begin(data)
    path=data['root']/'different-store';path.mkdir(mode=0o700)
    other=t.Generations(path,manager.registry)
    try:
        with pytest.raises(ReviewRefused):
            with other.locked(controller=False):pass
        with pytest.raises(ReviewRefused):other.identity_begin_request(data['python'],30051,data['identity_review'])
    finally:other.close()


@linux
def test_selected_identity_with_missing_audit_requires_explicit_recovery(uid_lab,monkeypatch):
    data=uid_lab;manager=data['manager'];begin=uid_begin(data);data['uid_state']['uid']=data['new_uid']
    request,evidence=manager.identity_commit_request(data['python'],begin['transaction']);write=manager.write
    def fail(path,raw):
        if Path(path).name=='identity-audit.json':raise OSError(errno.ENOSPC,'synthetic audit fault')
        return write(path,raw)
    with monkeypatch.context() as m:
        m.setattr(manager,'write',fail)
        with pytest.raises(OSError):manager.identity_commit(data['python'],request,evidence,'IDENTITY_COMMIT '+t.digest(canonical(request)))
    assert manager.active()[0]==begin['generation']
    with pytest.raises(ReviewRefused):manager.identity_gate()
    request,evidence=manager.identity_commit_request(data['python'],begin['transaction'])
    manager.identity_commit(data['python'],request,evidence,'IDENTITY_COMMIT '+t.digest(canonical(request)))
    manager.identity_gate()


@linux
def test_identity_failed_fsync_keeps_durable_refusal_boundary(uid_lab,monkeypatch):
    data=uid_lab;manager=data['manager'];request,evidence=manager.identity_begin_request(data['python'],data['new_uid'],data['identity_review'])
    real=os.fsync;count=[0]
    def fail(fd):
        count[0]+=1
        if count[0]==3:raise OSError(errno.EIO,'synthetic synchronization fault')
        return real(fd)
    with monkeypatch.context() as m:
        m.setattr(os,'fsync',fail)
        with pytest.raises(OSError):manager.identity_begin(data['python'],request,evidence,'IDENTITY_BEGIN '+t.digest(canonical(request)))
    with pytest.raises(ReviewRefused):
        with manager.locked():pass
    assert (manager.registry/'identity-owner.json').exists()


@linux
@pytest.mark.parametrize('alter',['schema','proof','origin','transaction','base','contract','unknown'])
def test_identity_forged_generation_refused(uid_lab,alter):
    data=uid_lab;manager=data['manager'];begin=uid_begin(data);name=uid_commit(data,begin)
    path=manager.path(name)/'ready.json';value=json.loads(path.read_bytes())
    if alter=='schema':value['schema']=True
    elif alter=='proof':value['identity']['host']='0'*64
    elif alter=='origin':value['identity']['origin']=name
    elif alter=='transaction':value['identity']['transaction']='0'*32
    elif alter=='base':value['files']['base-runtime.json']='0'*64
    elif alter=='contract':value['authorization']['contract']='0'*64
    else:value['unknown']=True
    path.write_bytes(canonical(value))
    with pytest.raises(ReviewRefused):manager.check(name)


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

@linux
@pytest.mark.parametrize('location',[
    '/etc/systemd/system','/run/systemd/system','/run/systemd/transient',
    '/run/systemd/generator.early','/run/systemd/generator','/run/systemd/generator.late',
    '/usr/local/lib/systemd/system','/usr/lib/systemd/system'])
@pytest.mark.parametrize('kind',['socket','dropin'])
def test_identity_collector_systemd_locations(lab,monkeypatch,location,kind):
    test_identity_resource_collector_fail_closed(lab,monkeypatch,'none')
    audit=lab['root']/'audit'
    unit=audit/('fixture.socket' if kind=='socket' else 'override.conf')
    old=json.loads(lab['runtime_path'].read_bytes())['accounts']['voting'][0]
    unit.write_text('[Socket]\nSocketUser='+str(old)+'\n')
    actual=Path
    # Map a virtual systemd location into the private test filesystem. The
    # collector's path classification, parser and refusal are not replaced.
    monkeypatch.setattr(t,'Path',lambda value: audit if str(value)==location else actual(value))
    monkeypatch.setattr(t.os,'walk',lambda *a,**k:iter([(str(audit),[],[unit.name])]))
    runtime=json.loads(lab['runtime_path'].read_bytes())
    with pytest.raises(ReviewRefused):
        t.identity_evidence(runtime,{},30050,old,lab['root']/'inputs/review.json',lab['manager'].root)


@linux
@pytest.mark.parametrize('value,accepted',[
    ('evote_voting',False),('root',True),('12345',True),
    ('%i',False),('$ACCOUNT',False),('999\\\\',False),('"root"',False)])
def test_identity_collector_systemd_values(lab,monkeypatch,value,accepted):
    test_identity_resource_collector_fail_closed(lab,monkeypatch,'none')
    audit=lab['root']/'audit';unit=audit/'fixture.socket'
    unit.write_text('[Socket]\nSocketUser='+value+'\n')
    monkeypatch.setattr(t,'SYSTEMD_ROOTS',(str(audit),))
    monkeypatch.setattr(t.os,'walk',lambda *a,**k:iter([(str(audit),[],[unit.name])]))
    runtime=json.loads(lab['runtime_path'].read_bytes());old=runtime['accounts']['voting'][0]
    def invoke():return t.identity_evidence(runtime,{},30050,old,lab['root']/'inputs/review.json',lab['manager'].root)
    if accepted:assert invoke()['filesystem']
    else:
        with pytest.raises(ReviewRefused):invoke()


@linux
@pytest.mark.parametrize('failure',['unavailable','changed'])
def test_identity_collector_systemd_manager_refusal(lab,monkeypatch,failure):
    test_identity_resource_collector_fail_closed(lab,monkeypatch,'none')
    monkeypatch.setattr(t,'systemd_identity_snapshot',
        Mock(side_effect=ReviewRefused('IDENTITY')) if failure=='unavailable' else Mock(side_effect=['a','b']))
    runtime=json.loads(lab['runtime_path'].read_bytes())
    with pytest.raises(ReviewRefused):
        t.identity_evidence(runtime,{},30050,runtime['accounts']['voting'][0],lab['root']/'inputs/review.json',lab['manager'].root)


@pytest.mark.parametrize('failure',['none','user','socket','path','fragment','unavailable','malformed','root_user_manager'])
def test_systemd_effective_snapshot_validation(monkeypatch,failure):
    exists=Path.exists
    monkeypatch.setattr(Path,'exists',lambda p:failure=='root_user_manager' if str(p)=='/run/user/0/systemd' else exists(p))
    from types import SimpleNamespace as NS
    outputs=['/etc/systemd/system\n', '[{"unit":"fixture.socket"}]',
        'Id=fixture.socket\nLoadState=loaded\nFragmentPath=/etc/systemd/system/fixture.socket\nDropInPaths=\nSocketUser=root\n']
    if failure=='user':outputs[2]+='User=999\n'
    elif failure=='socket':outputs[2]=outputs[2].replace('SocketUser=root','SocketUser=999')
    elif failure=='path':outputs[0]='/unreviewed/units'
    elif failure=='fragment':outputs[2]=outputs[2].replace('/etc/systemd/system/fixture.socket','/unreviewed/fixture.socket')
    elif failure=='malformed':outputs[1]='{}'
    outputs.insert(0,'255.4-1ubuntu8.17')
    calls=[]
    def command(argv,**kwargs):
        calls.append(argv)
        assert argv[:3]==['/usr/bin/systemctl','--system','--no-pager']
        assert kwargs['timeout']==5 and kwargs['capture_output']
        return NS(returncode=1 if failure=='unavailable' else 0,stdout=outputs.pop(0).encode())
    monkeypatch.setattr(t.subprocess,'run',command)
    if failure=='none':assert len(t.systemd_identity_snapshot(999,30050))==64
    else:
        with pytest.raises(ReviewRefused):t.systemd_identity_snapshot(999,30050)
    assert bool(calls)==(failure!='root_user_manager')

@pytest.mark.parametrize('text',[
    '[Service]\nUser=%i\n', '[Service]\nUser=9\\n99\n',
    '.include /unobserved/config', '[Service]\nPrivateUsers=yes\n',
    '[Service]\nRootDirectory=/unobserved/root\n'])
def test_systemd_unresolved_configuration_refuses(text):
    with pytest.raises(ReviewRefused):t.systemd_unit_text(text.encode(),999,30050)


@pytest.mark.parametrize('path',[
    '/root/.config/systemd/user/test.socket.d/override.conf',
    '/home/example/.local/share/systemd/user/test.service',
    '/run/user/1000/systemd/generator/test.service'])
def test_systemd_user_resource_locations(path):
    assert t.systemd_resource(Path(path))

@pytest.mark.parametrize('instance,refused',[
    (None,False),('12345',False),('999',True),('30050',True),
    ('evote_voting',True),(r'\\x39\\x39\\x39',True)])
def test_systemd_template_concrete_identity(instance,refused):
    template=b'[Service]\nUser=%i\n'
    records=[('user@.service',template)]
    if instance is not None:records.append(('user@'+instance+'.service',b'[Unit]\nDescription=fixture\n'))
    if refused:
        with pytest.raises(ReviewRefused):t.systemd_check_units(records,999,30050)
    else:assert t.systemd_check_units(records,999,30050)


@pytest.mark.parametrize('edge',['Wants','Requires','Unit','Service','Also','WantedBy'])
def test_systemd_deferred_template_activation(edge):
    records=[('user@.service',b'[Service]\nUser=%i\n'),
        ('activation.target',('[Unit]\n'+edge+'=user@999.service\n').encode())]
    with pytest.raises(ReviewRefused):t.systemd_check_units(records,999,30050)


def test_systemd_template_default_and_dropin_refusal():
    for records in (
        [('user@.service',b'[Service]\nUser=%i\n[Install]\nDefaultInstance=999\n')],
        [('user@12345.service',b'[Service]\nUser=999\n')],
        [('user@999.socket',b'[Socket]\nListenStream=/unused\n'),('user@.service',b'[Service]\nUser=%i\n')]):
        with pytest.raises(ReviewRefused):t.systemd_check_units(records,999,30050)


@pytest.mark.parametrize('value',['%x','%u','prefix%i','%i%s'])
def test_systemd_template_unknown_identity_refuses(value):
    with pytest.raises(ReviewRefused):
        t.systemd_check_units([('user@.service',('[Service]\nUser='+value+'\n').encode())],999,30050)


@linux
def test_actual_ubuntu_user_template_is_not_unconditional_refusal():
    path=Path('/usr/lib/systemd/system/user@.service')
    assert path.is_file()
    raw=t.bounded_bytes(path,1000000)
    assert b'User=%i' in raw
    t.systemd_check_units([('user@.service',raw)],999,30050)
    t.systemd_check_units([('user@.service',raw),('user@12345.service',b'[Unit]\nDescription=unrelated\n')],999,30050)
    with pytest.raises(ReviewRefused):
        t.systemd_check_units([('user@.service',raw),('user@999.service',b'[Unit]\nDescription=conflict\n')],999,30050)

    for edge in (b'Wants=user@999.service',b'Wants=user@%x.service'):
        with pytest.raises(ReviewRefused):
            t.systemd_check_units([('user@.service',raw),
                ('deferred.target',b'[Unit]\n'+edge+b'\n')],999,30050)
    with pytest.raises(ReviewRefused):
        t.systemd_check_units([('alias@999.service',raw)],999,30050)


@pytest.mark.parametrize('alias,target,value,allowed',[
    ('alias@999.service','user@.service','%i',True),
    ('alias@12345.service','user@999.service','%i',False),
    ('alias.service','999.service','%p',False),
    ('alias@12345.service','user@12345.service','%I',True),
    ('alias.service','user@.service','%i',False)])
def test_systemd_alias_identity_requires_proven_binding(alias,target,value,allowed):
    raw=('[Service]\nUser='+value+'\n').encode()
    if allowed:t.systemd_alias_identity(raw,alias,target)
    else:
        with pytest.raises(ReviewRefused):t.systemd_alias_identity(raw,alias,target)


@linux
@pytest.mark.parametrize('case',['uuidd','cloud','old_uid','new_uid','namespace_mode','dynamic',
    'privileged_exec','root_image','missing_resource','ambiguous_user','user_scope'])
def test_actual_collector_installed_ubuntu_identity_envelope(lab,monkeypatch,case):
    # Actual collector, actual installed bytes, NSS, executable and path metadata.
    # Only the surrounding disposable host census/manager is the existing unit fixture.
    test_identity_resource_collector_fail_closed(lab,monkeypatch,'none')
    audit=lab['root']/'audit';runtime=json.loads(lab['runtime_path'].read_bytes())
    installed=Path('/usr/lib/systemd/system/cloud-init-hotplugd.service' if case=='cloud' else '/usr/lib/systemd/system/uuidd.service')
    assert installed.is_file()
    raw=installed.read_bytes()
    if case=='old_uid':raw=raw.replace(b'User=uuidd',('User='+str(runtime['accounts']['voting'][0])).encode())
    elif case=='new_uid':raw=raw.replace(b'User=uuidd',b'User=30050')
    elif case=='namespace_mode':raw=raw.replace(b'PrivateUsers=yes',b'PrivateUsers=full')
    elif case=='dynamic':raw+=b'\nDynamicUser=yes\n'
    elif case=='privileged_exec':raw=raw.replace(b'ExecStart=/',b'ExecStart=+/')
    elif case=='root_image':raw+=b'\nRootImage=/unobserved/image\n'
    elif case=='missing_resource':raw=raw.replace(b'/var/lib/libuuid/',b'/unobserved/missing-resource')
    elif case=='ambiguous_user':raw+=b'\nUser=root\n'
    unit=audit/installed.name;unit.write_bytes(raw)
    monkeypatch.setattr(t,'SYSTEMD_ROOTS',(str(audit),) if case!='user_scope' else ())
    if case=='user_scope':
        # A user-manager namespace cannot inherit system-manager assumptions.
        original=t.systemd_resource
        monkeypatch.setattr(t,'systemd_resource',lambda p:p==unit or original(p))
    monkeypatch.setattr(t.os,'walk',lambda *a,**k:iter([(str(audit),[],[unit.name])]))
    call=lambda:t.identity_evidence(runtime,{},30050,runtime['accounts']['voting'][0],lab['root']/'inputs/review.json',lab['manager'].root)
    if case in {'uuidd','cloud'}:assert call()['filesystem']
    else:
        with pytest.raises((ReviewRefused,OSError,KeyError)):call()


@linux
def test_installed_systemd_unit_set_bounded_compatibility():
    # Revalidate the one assessed installed set, without claiming host eligibility.
    root=Path('/usr/lib/systemd/system')
    files=sorted(p for p in root.iterdir() if p.is_file() and not p.is_symlink() and
        p.suffix in {'.service','.socket','.timer','.target','.path','.mount','.slice','.scope','.swap','.automount'})
    assert len(files)<=4096
    for path in files:
        t.systemd_check_units([(path.name,t.bounded_bytes(path,1000000))],999,30050,system_units={path.name})


@pytest.mark.parametrize('raw',[
    b'[Service]\nUser=999\nPrivateUsers=yes\n',
    b'[Service]\nUser=root\nPrivateUsers=yes\nProtectSystem=strict\nProtectHome=yes\n',
    b'[Service]\nUser=missing_unresolvable_identity\nPrivateUsers=yes\n',
    b'[Service]\nPrivateUsers=full\n'])
def test_namespace_conflict_or_unknown_never_infers_irrelevance(raw):
    with pytest.raises((ReviewRefused,KeyError)):
        t.systemd_check_units([('fixture.service',raw)],999,30050,system_units={'fixture.service'})


@linux
def test_namespace_evidence_is_bound_to_nss_and_resources():
    import pwd
    raw=Path('/usr/lib/systemd/system/uuidd.service').read_bytes()
    proof=t.systemd_unit_text(raw,999,30050,'uuidd.service',system_scope=True)
    assert proof['relevance']=='unrelated' and proof['mapping']=='boolean-minimal'
    assert pwd.getpwnam('uuidd').pw_uid in proof['uids']
    assert proof['resources'] and proof['executables']
    assert not {999,30050}&set(proof['uids'])


def test_uid_and_gid_domains_are_not_conflated():
    # A group number equal to an unrelated UID is not itself a UID mapping.
    t.systemd_unit_text(b'[Service]\nUser=root\nGroup=999\n',999,30050)


def test_logical_continuation_does_not_hide_uid_conflicts():
    with pytest.raises(ReviewRefused):
        t.systemd_check_units([('a.service',b'[Service]\nUser=\\\n# comment\n999\n')],999,30050)


@linux
@pytest.mark.parametrize('failure',['version','nss_race','capability'])
def test_namespace_evidence_unavailable_or_changed_is_unknown(monkeypatch,failure):
    import pwd
    from types import SimpleNamespace as NS
    raw=Path('/usr/lib/systemd/system/uuidd.service').read_bytes()
    if failure=='version':
        monkeypatch.setattr(t.subprocess,'run',lambda *a,**k:NS(returncode=0,stdout=b'systemd 256\n'))
    elif failure=='capability':
        get=t.os.getxattr
        monkeypatch.setattr(t.os,'getxattr',lambda p,key,**kw:b'changed' if key=='security.capability' else get(p,key,**kw))
    else:
        get=pwd.getpwnam;calls=[0]
        def lookup(name):
            if name=='uuidd':
                calls[0]+=1
                value=get(name)
                if calls[0]>1:return pwd.struct_passwd((value.pw_name,value.pw_passwd,999,value.pw_gid,value.pw_gecos,value.pw_dir,value.pw_shell))
                return value
            return get(name)
        monkeypatch.setattr(pwd,'getpwnam',lookup)
    with pytest.raises(ReviewRefused):
        t.systemd_check_units([('uuidd.service',raw)],999,30050,system_units={'uuidd.service'})


@linux
def test_namespace_named_identity_conflict_uses_actual_nss():
    import pwd
    raw=Path('/usr/lib/systemd/system/uuidd.service').read_bytes()
    target=pwd.getpwnam('uuidd').pw_uid
    with pytest.raises(ReviewRefused) as error:
        t.systemd_check_units([('uuidd.service',raw)],999,target,system_units={'uuidd.service'})
    assert error.value.code=='OWNERSHIP'


@linux
def test_actual_collector_unrelated_user_cannot_hide_resource_conflict(lab,monkeypatch):
    test_identity_resource_collector_fail_closed(lab,monkeypatch,'none')
    runtime=json.loads(lab['runtime_path'].read_bytes());old=runtime['accounts']['voting'][0]
    audit=lab['root']/'audit';resource=audit/'owned-resource';resource.mkdir()
    os.chown(resource,old,runtime['accounts']['voting'][1])
    raw=Path('/usr/lib/systemd/system/uuidd.service').read_bytes().replace(b'/var/lib/libuuid/',str(resource).encode())
    unit=audit/'uuidd.service';unit.write_bytes(raw)
    monkeypatch.setattr(t,'SYSTEMD_ROOTS',(str(audit),))
    monkeypatch.setattr(t.os,'walk',lambda *a,**k:iter([(str(audit),[],[unit.name])]))
    with pytest.raises(ReviewRefused) as error:
        t.identity_evidence(runtime,{},30050,old,lab['root']/'inputs/review.json',lab['manager'].root)
    assert error.value.code=='OWNERSHIP'


def installed_systemd_aggregate():
    import time
    records=[];system=set();other=set();visited=set();missing=[];deadline=time.monotonic()+30
    suffixes={'.service','.socket','.timer','.path','.target','.mount','.automount','.slice','.swap','.scope','.device','.conf'}
    for folder in t.SYSTEMD_ROOTS:
        base=Path(folder)
        if not base.exists():continue
        actual=base.resolve()
        if actual in visited:continue
        visited.add(actual)
        def fail(_):raise ReviewRefused('OWNERSHIP')
        for directory,dirs,files in os.walk(base,followlinks=False,onerror=fail):
            assert time.monotonic()<deadline
            for name in files:
                path=Path(directory)/name
                if path.suffix not in suffixes:continue
                assert len(records)<4096
                origin=t.systemd_unit_name(path)
                if path.is_symlink():
                    raw,origin,absence=t.systemd_unit_link(path)
                    if raw is None:
                        if absence is not None:missing.append((path,absence))
                        continue
                else:raw=t.bounded_bytes(path,1000000)
                unit=t.systemd_unit_name(path);records.append((unit,raw,origin))
                (system if '/user' not in folder and '/xdg/' not in folder else other).add(unit)
    assert records
    assert all(t.systemd_inactive_link(path)==proof for path,proof in missing)
    return records,system-other


@linux
def test_mandatory_installed_systemd_aggregate():
    records,system=installed_systemd_aggregate()
    assert any(name=='getty@.service' for name,raw,origin in records)
    assert t.systemd_check_units(records,999,30050,system_units=system)


@linux
def test_installed_getty_provenance_and_explicit_instance(tmp_path):
    raw=t.bounded_bytes('/usr/lib/systemd/system/getty@.service',1000000)
    assert b'DefaultInstance=tty1' in raw
    alias=tmp_path/'getty@tty1.service'
    alias.symlink_to('/usr/lib/systemd/system/getty@.service')
    target=alias.resolve(strict=True)
    verified=t.read(target,1000000)
    t.systemd_alias_identity(verified,t.systemd_unit_name(alias),t.systemd_unit_name(target))
    assert verified==raw
    t.systemd_check_units([('getty@.service',raw),(alias.name,verified,target.name)],999,30050)
    # An explicit instance need not equal the template's installation default.
    t.systemd_check_units([('getty@tty2.service',raw,'getty@.service')],999,30050)
    for origin in ('getty.service','../getty@.service','getty@.socket'):
        with pytest.raises(ReviewRefused):
            t.systemd_check_units([('getty@tty1.service',raw,origin)],999,30050)
    with pytest.raises(ReviewRefused):t.systemd_check_units([('getty@tty1.service',raw)],999,30050)


@pytest.mark.parametrize('value',['','../tty1','%i','tty 1'])
def test_default_instance_requires_valid_template_provenance(value):
    raw=('[Service]\nUser=%i\n[Install]\nDefaultInstance='+value+'\n').encode()
    with pytest.raises(ReviewRefused):
        t.systemd_check_units([('user@1000.service',raw,'user@.service')],999,30050)


def test_default_instance_never_hides_conflicting_explicit_alias():
    raw=b'[Service]\nUser=%i\n[Install]\nDefaultInstance=1000\n'
    with pytest.raises(ReviewRefused):
        t.systemd_check_units([('user@999.service',raw,'user@.service')],999,30050)


@pytest.fixture
def dangling_systemd_lab(monkeypatch):
    import tempfile
    root=Path(tempfile.mkdtemp(prefix='evote-dangling-',dir='/var/lib'));root.chmod(0o700)
    search=root/'units';search.mkdir(mode=0o755)
    wants=search/'multi-user.target.wants';wants.mkdir(mode=0o755)
    link=wants/'optional.service';link.symlink_to(search/'optional.service')
    manager=dict(version='255.4',paths=[str(search)],units=[],jobs=[])
    monkeypatch.setattr(t,'SYSTEMD_ROOTS',(str(search),))
    monkeypatch.setattr(t,'systemd_manager_resolution',lambda:deepcopy(manager))
    try:yield root,search,link,manager
    finally:
        import shutil
        shutil.rmtree(root)  # Exclusively created disposable fixture.


@linux
def test_stable_dangling_activation_is_evidenced_not_fabricated(dangling_systemd_lab):
    root,search,link,manager=dangling_systemd_lab
    raw,origin,proof=t.systemd_unit_link(link)
    assert raw is origin is None
    assert proof['classification']=='inactive-unresolvable' and proof['absence']
    assert t.systemd_inactive_link(link)==proof


@linux
@pytest.mark.parametrize('failure',['active','loaded','alias','job','alternate','template','loop','owner','permission','appearance'])
def test_dangling_link_conflict_unknown_and_races_refuse(dangling_systemd_lab,monkeypatch,failure):
    root,search,link,manager=dangling_systemd_lab
    state=dict(unit='optional.service',load='not-found',active='inactive',sub='dead')
    if failure in {'active','loaded','alias'}:
        if failure=='active':state.update(active='active',sub='running')
        elif failure=='loaded':state['load']='loaded'
        else:state['following']='other.service'
        manager['units']=[state]
    elif failure=='job':manager['jobs']=[{'unit':'optional.service'}]
    elif failure=='alternate':
        alternate=root/'alternate';alternate.mkdir();(alternate/'optional.service').write_bytes(b'[Service]\nUser=999\n')
        manager['paths'].insert(0,str(alternate))
    elif failure=='template':
        link.unlink();link=search/'instance@999.service';link.symlink_to(search/'missing@999.service')
        (search/'instance@.service').write_bytes(b'[Service]\nUser=%i\n')
    elif failure=='loop':
        (search/'optional.service').symlink_to(link)
    elif failure=='owner':os.lchown(link,62098,62098)
    elif failure=='permission':
        original=t.systemd_absence
        def denied(path,*a,**k):raise PermissionError('PRIVATE_CANARY')
        monkeypatch.setattr(t,'systemd_absence',denied)
    else:
        calls=[0]
        def observation():
            calls[0]+=1
            if calls[0]==2:(search/'optional.service').write_bytes(b'[Service]\nUser=999\n')
            return deepcopy(manager)
        monkeypatch.setattr(t,'systemd_manager_resolution',observation)
    with pytest.raises((ReviewRefused,OSError,RuntimeError)):
        t.systemd_unit_link(link)


@linux
def test_dangling_ambiguity_never_treats_manager_failure_as_absence(dangling_systemd_lab,monkeypatch):
    _,_,link,_=dangling_systemd_lab
    monkeypatch.setattr(t,'systemd_manager_resolution',Mock(side_effect=ReviewRefused('IDENTITY')))
    with pytest.raises(ReviewRefused):t.systemd_unit_link(link)


@linux
@pytest.mark.parametrize('appears',[False,True])
def test_actual_identity_collector_binds_and_rechecks_absent_unit(lab,monkeypatch,appears):
    test_identity_resource_collector_fail_closed(lab,monkeypatch,'none')
    audit=lab['root']/'audit';wants=audit/'multi-user.target.wants';wants.mkdir()
    link=wants/'optional.service';link.symlink_to(audit/'optional.service')
    monkeypatch.setattr(t,'SYSTEMD_ROOTS',(str(audit),))
    calls=[0]
    def manager():
        calls[0]+=1
        if appears and calls[0]==3:(audit/'optional.service').write_bytes(b'[Service]\nUser=999\n')
        return dict(version='255.4',paths=[str(audit)],units=[],jobs=[])
    monkeypatch.setattr(t,'systemd_manager_resolution',manager)
    monkeypatch.setattr(t.os,'walk',lambda *a,**k:iter([(str(wants),[],[link.name])]))
    runtime=json.loads(lab['runtime_path'].read_bytes());old=runtime['accounts']['voting'][0]
    invoke=lambda:t.identity_evidence(runtime,{},30050,old,lab['root']/'inputs/review.json',lab['manager'].root)
    if appears:
        with pytest.raises(ReviewRefused):invoke()
    else:
        assert invoke()['filesystem']
        assert calls[0]==4  # Initial two observations and final two observations.


@pytest.mark.parametrize('job_text,refused',[(b'',False),(b'42 optional.service start waiting\n',False),
    (b'No jobs running.\n',True),(b'PRIVATE_CANARY invalid\n',True)])
def test_nonloading_job_listing_format_is_strict(monkeypatch,job_text,refused):
    from types import SimpleNamespace as NS
    values=iter([b'255.4',b'/etc/systemd/system\n',b'[]',job_text])
    def command(argv,**kw):
        if argv[-1]=='--plain':assert '--no-legend' in argv
        return NS(returncode=0,stdout=next(values))
    monkeypatch.setattr(t.subprocess,'run',command)
    if refused:
        with pytest.raises(ReviewRefused):t.systemd_manager_resolution()
    else:
        value=t.systemd_manager_resolution()
        assert len(value['jobs'])==(0 if not job_text else 1)


@linux
def test_feedback_known_refusals_use_production_validators(dangling_systemd_lab,monkeypatch):
    root,search,link,manager=dangling_systemd_lab
    manager['units']=[dict(unit=link.name,load='loaded',active='active',sub='running')]
    # Reproduced configuration classes, not unit-name acceptance exceptions.
    (search/'dynamic.service').write_bytes(b'[Service]\nDynamicUser=yes\nPrivateUsers=yes\n')
    monkeypatch.setattr(t,'systemd_identity_snapshot',lambda *a:'snapshot')
    result=t.identity_admission_feedback(999,30050,[988])
    assert any(v['stage']=='link' and v['code']=='LIFECYCLE' for v in result['refusals'])
    assert any(v['stage']=='aggregate' and v['code']=='ENVIRONMENT' for v in result['refusals'])
    assert not result['eligible'] and not result['release_acceptance']
    assert not result['full_host_eligibility']


@linux
@pytest.mark.parametrize('failure',['permission','unknown','drift','deadline','process_conflict'])
def test_feedback_bounded_failures_and_secret_suppression(dangling_systemd_lab,monkeypatch,failure):
    root,search,link,manager=dangling_systemd_lab
    (search/'safe.service').write_bytes(b'[Service]\nUser=1000\n')
    monkeypatch.setattr(t,'systemd_identity_snapshot',lambda *a:'snapshot')
    if failure in {'permission','unknown'}:
        def failed(*a):raise (PermissionError if failure=='permission' else RuntimeError)('SECRET_CANARY')
        monkeypatch.setattr(t,'systemd_unit_link',failed)
    elif failure=='drift':
        calls=[0];original=t.systemd_unit_link
        def changed(path):
            calls[0]+=1
            return original(path) if calls[0]==1 else (None,None,{'SECRET_CANARY':True})
        monkeypatch.setattr(t,'systemd_unit_link',changed)
    elif failure=='deadline':
        ticks=[0]
        def clock():ticks[0]+=200;return ticks[0]
        monkeypatch.setattr(t.time,'monotonic',clock)
    else:
        monkeypatch.setattr(t,'process_identity',lambda pid:dict(uids=[999],gids=[988],groups=[]))
    result=t.identity_admission_feedback(999,30050,[988])
    assert not result['eligible'] and 'SECRET_CANARY' not in json.dumps(result)
    assert len(result['refusals'])<=40 and all(0<v['count']<=4096 for v in result['refusals'])
    categories={v['category'] for v in result['refusals']}
    assert {'permission':'unavailable','unknown':'unavailable','drift':'observation_drift',
        'deadline':'budget_exhausted','process_conflict':'conflict'}[failure] in categories


@linux
def test_feedback_success_cannot_authorize_transition(dangling_systemd_lab,monkeypatch):
    root,search,link,manager=dangling_systemd_lab
    (search/'safe.service').write_bytes(b'[Service]\nUser=1000\n')
    monkeypatch.setattr(t,'systemd_identity_snapshot',lambda *a:'snapshot')
    monkeypatch.setattr(t,'process_identity',lambda pid:dict(uids=[0],gids=[0],groups=[]))
    monkeypatch.setattr(t.Generations,'identity_begin',lambda *a:pytest.fail('mutation'))
    result=t.identity_admission_feedback(999,30050,[988])
    assert result['eligible'] and result['complete']
    assert result['release_acceptance'] is result['full_host_eligibility'] is False


@linux
@pytest.mark.parametrize('gids',[[],[True],[-1],[1]*33])
def test_feedback_invalid_protected_identity_refuses(gids):
    with pytest.raises(ReviewRefused):t.identity_admission_feedback(999,30050,gids)


@linux
@pytest.mark.parametrize('old,new',[(0,30050),(-1,30050),(2**32-1,30050),
    (2**32,30050),(999,0),(999,-1),(999,2**32-1),(999,2**32),
    (True,30050),(999,False),('999',30050),(999,30050.0),(999,999)])
def test_feedback_uid_bounds_and_types(old,new):
    with pytest.raises(ReviewRefused):t.identity_admission_feedback(old,new,[988])


@linux
@pytest.mark.parametrize('old,new',[(1,2**32-2),(2**32-2,1)])
def test_feedback_valid_uid_edges(dangling_systemd_lab,monkeypatch,old,new):
    root,search,link,manager=dangling_systemd_lab
    (search/'safe.service').write_bytes(b'[Service]\nUser=1000\n')
    monkeypatch.setattr(t,'systemd_identity_snapshot',lambda *a:'snapshot')
    monkeypatch.setattr(t,'process_identity',lambda pid:dict(uids=[0],gids=[0],groups=[]))
    assert t.identity_admission_feedback(old,new,[988])['eligible']


@linux
@pytest.mark.parametrize('kind',['refused','unavailable','overrun','aggregate_overrun'])
def test_feedback_manager_completion_and_late_deadline(dangling_systemd_lab,monkeypatch,kind):
    root,search,link,manager=dangling_systemd_lab
    (search/'safe.service').write_bytes(b'[Service]\nUser=1000\n')
    clock=[0];monkeypatch.setattr(t.time,'monotonic',lambda:clock[0])
    monkeypatch.setattr(t,'process_identity',lambda pid:dict(uids=[0],gids=[0],groups=[]))
    def observe(*a):
        if kind=='refused':raise ReviewRefused('ENVIRONMENT')
        if kind=='unavailable':raise PermissionError('SECRET_CANARY')
        if kind=='overrun':clock[0]=181
        return 'snapshot'
    monkeypatch.setattr(t,'systemd_identity_snapshot',observe)
    if kind=='aggregate_overrun':
        def aggregate(*a,**k):clock[0]=181;return 'proof'
        monkeypatch.setattr(t,'systemd_check_units',aggregate)
    result=t.identity_admission_feedback(999,30050,[988])
    assert result['execution_completed']
    assert not any(result[k] for k in ('complete','evidence_complete','predicates_satisfied','eligible'))
    assert 'SECRET_CANARY' not in json.dumps(result)
    assert any(v['category']==('budget_exhausted' if 'overrun' in kind else
        'unsupported' if kind=='refused' else 'unavailable') for v in result['refusals'])


@linux
@pytest.mark.parametrize('failure',[FileNotFoundError,PermissionError,ReviewRefused])
def test_feedback_unavailable_process_does_not_hide_later_conflict(dangling_systemd_lab,monkeypatch,failure):
    root,search,link,manager=dangling_systemd_lab
    (search/'safe.service').write_bytes(b'[Service]\nUser=1000\n')
    monkeypatch.setattr(t,'systemd_identity_snapshot',lambda *a:'snapshot')
    original=t.Path.iterdir
    monkeypatch.setattr(t.Path,'iterdir',lambda path:iter([Path('/proc/111'),Path('/proc/222')])
        if path==Path('/proc') else original(path))
    seen=[]
    def process(pid):
        seen.append(pid)
        if pid==111:raise failure('IDENTITY' if failure is ReviewRefused else 'SECRET_CANARY')
        return dict(uids=[999],gids=[988],groups=[])
    monkeypatch.setattr(t,'process_identity',process)
    result=t.identity_admission_feedback(999,30050,[988])
    assert seen==[111,222] and result['process_samples']==1
    assert not result['evidence_complete'] and not result['eligible']
    assert any(v['stage']=='process_sample' for v in result['refusals'])
    assert any(v['stage']=='processes' and v['category']=='conflict' for v in result['refusals'])
    assert 'SECRET_CANARY' not in json.dumps(result)


@pytest.mark.parametrize('reason',['systemd_manager_01','systemd_link_06','systemd_namespace_05','PRIVATE_CANARY'])
def test_feedback_predicate_reason_is_allowlisted(reason):
    t._systemd_require(True,'IDENTITY',identifier=reason)
    with pytest.raises(ReviewRefused) as error:
        t._systemd_require(False,'IDENTITY',identifier=reason)
    assert error.value.code=='IDENTITY'
    details=t.refusal_details(error.value)
    assert details['check']==(reason if reason in t.REFUSAL_CHECKS else 'unknown')
    assert 'PRIVATE_CANARY' not in json.dumps(details)


@linux
def test_feedback_reports_innermost_production_predicate(dangling_systemd_lab,monkeypatch):
    root,search,link,manager=dangling_systemd_lab
    manager['units']=[dict(unit=link.name,load='loaded',active='active',sub='running')]
    (search/'dynamic.service').write_bytes(b'[Service]\nDynamicUser=yes\nPrivateUsers=yes\n')
    def manager_refusal(*args):t._systemd_require(False,'IDENTITY',identifier='systemd_manager_01')
    monkeypatch.setattr(t,'systemd_identity_snapshot',manager_refusal)
    result=t.identity_admission_feedback(999,30050,[988])
    assert all(v['reason'] in t.REFUSAL_CHECKS or v['reason']=='unknown' for v in result['refusals'])
    assert any(v['stage']=='manager' and v['reason']=='systemd_manager_01' for v in result['refusals'])
    assert any(v['stage']=='link' and v['reason'].startswith('systemd_link_') for v in result['refusals'])
    assert any(v['stage']=='aggregate' and v['reason'].startswith('systemd_namespace_') for v in result['refusals'])


@pytest.mark.parametrize('name',['-.mount','-operand.service'])
def test_manager_leading_hyphen_is_a_separated_operand(monkeypatch,name):
    from types import SimpleNamespace as NS
    original=Path.exists
    monkeypatch.setattr(Path,'exists',lambda p:False if str(p)=='/run/user/0/systemd' else original(p))
    def command(argv,**kwargs):
        if '--property=Version' in argv:raw=b'255.4'
        elif '--property=UnitPath' in argv:raw=b'/usr/lib/systemd/system'
        elif 'list-units' in argv:raw=json.dumps([dict(unit=name)]).encode()
        else:
            assert argv[-2:]==['--',name]
            raw=('Id='+name+'\nLoadState=loaded\nFragmentPath=\nDropInPaths=\n').encode()
        return NS(returncode=0,stdout=raw)
    monkeypatch.setattr(t.subprocess,'run',command)
    assert t.systemd_identity_snapshot(999,30050)


@pytest.mark.parametrize('name',['','bad\n.service','bad .service','x'*256])
def test_manager_invalid_name_still_refuses(monkeypatch,name):
    from types import SimpleNamespace as NS
    original=Path.exists
    monkeypatch.setattr(Path,'exists',lambda p:False if str(p)=='/run/user/0/systemd' else original(p))
    values=iter([b'255.4',b'/usr/lib/systemd/system',json.dumps([dict(unit=name)]).encode()])
    monkeypatch.setattr(t.subprocess,'run',lambda *a,**k:NS(returncode=0,stdout=next(values)))
    with pytest.raises(ReviewRefused):t.systemd_identity_snapshot(999,30050)


def systemd_diagnostic_payload():
    import yaml,ast
    value=yaml.safe_load((Path(t.__file__).parents[1]/'.github/workflows/guarded-full-election-e2e.yml').read_text())
    job=value['jobs']['systemd-diagnostic-only']
    command=job['steps'][-1]['run']
    code=command.split("<<'PY'\n",1)[1].rsplit('\nPY',1)[0]
    ast.parse(code)
    return value,job,code


def test_diagnostic_routing_preserves_normal_acceptance():
    value,job,code=systemd_diagnostic_payload()
    assert value['on']['workflow_dispatch']['inputs']['diagnostic_only']['default'] is False
    assert job['if']=="github.event_name == 'workflow_dispatch' && inputs.diagnostic_only"
    assert value['jobs']['guarded-full-election-e2e']['if']=="github.ref != 'refs/heads/validate/identity-admission-wp2' && (github.event_name != 'workflow_dispatch' || !inputs.diagnostic_only)"
    assert job['runs-on']=='ubuntu-24.04' and job['timeout-minutes']==5
    assert '180s python3 -I -S -B' in job['steps'][-1]['run']
    assert value['permissions']=={'contents':'read'}
    assert 'NOT release acceptance' in job['name']
    assert 'upload-artifact' not in str(job)
    assert 'state' in code and 'post_election_state' in code


def test_isolated_feedback_routing_and_actual_production_call():
    import ast
    value,_,_=systemd_diagnostic_payload()
    assert value['on']['push']['branches']==['feat/guarded-local-runtime','validate/identity-admission-wp2']
    job=value['jobs']['identity-admission-feedback']
    assert job['if']=="github.event_name == 'push' && github.ref == 'refs/heads/validate/identity-admission-wp2'"
    assert job['runs-on']=='ubuntu-24.04' and job['timeout-minutes']==5
    command=job['steps'][3]['run'];code=command.split("<<'PY'\n",1)[1].rsplit('\nPY',1)[0]
    tree=ast.parse(code)
    assert any(isinstance(n,ast.ImportFrom) and n.module=='deployment.local_runtime_transition'
        and any(a.name=='identity_admission_feedback' for a in n.names) for n in ast.walk(tree))
    assert any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='identity_admission_feedback'
        and [ast.literal_eval(a) for a in n.args]==[999,30050,[988]] for n in ast.walk(tree))
    for text in ('240s','source_fingerprint','source_digest','${{ github.sha }}','HEAD^{tree}',
        'FEEDBACK_BINDING','FEEDBACK_RESULT',"sys.exit(0 if result['eligible'] else 1)"):
        assert text in command
    assert value['permissions']=={'contents':'read'} and 'continue-on-error' not in str(job)
    assert 'ast.parse' not in code and 'exec(' not in code and 'pytest' not in str(job)
    # Enumerate supported routing without changing expression semantics.
    for validation in (False,True):
        for event in ('push','workflow_dispatch'):
            for diagnostic in (False,True):
                acceptance=not validation and (event!='workflow_dispatch' or not diagnostic)
                feedback=validation and event=='push'
                assert not (acceptance and feedback)
                if not validation:assert acceptance==(event!='workflow_dispatch' or not diagnostic)


def test_diagnostic_field_filters_and_output_bound(capsys):
    import ast
    _,_,code=systemd_diagnostic_payload()
    tree=ast.parse(code)
    names={'safe_unit','category','identity','emit'}
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    scope={'re':__import__('re'),'json':json,'emitted':[0]}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'actual-diagnostic-output','exec'),scope)
    assert scope['safe_unit']('/private/SECRET_CANARY')=='unknown'
    assert scope['identity']('SECRET_CANARY=$password')=='unresolved'
    assert scope['category']('SECRET_CANARY',{'yes','no'})=='unknown'
    for i in range(100):scope['emit']('test',value='bounded')
    scope['emit']('summary',release_acceptance=False)
    lines=capsys.readouterr().out.splitlines()
    assert len(lines)==101 and 'SECRET_CANARY' not in '\n'.join(lines)
    assert json.loads(lines[-1].split(' ',1)[1])['release_acceptance'] is False


def test_extended_diagnostic_predicate_checklist_and_bounds():
    _,job,code=systemd_diagnostic_payload()
    for predicate in ('static_user','static_group','current','supplementary_gid_classes','future_range',
        'NoNewPrivileges','PermissionsStartOnly','RootImage','CapabilityBoundingSet','file_capabilities',
        'acl_overlap','fragment-evidence','activation-evidence','repeat-consistency','identity_stable'):
        assert predicate in code
    assert 'emitted[0]>=159' in code and job['timeout-minutes']==5
    assert "post_election_state='not-observed'" in code
    assert "'start'" not in [line.strip() for line in code.splitlines() if 'subprocess.run' in line]
