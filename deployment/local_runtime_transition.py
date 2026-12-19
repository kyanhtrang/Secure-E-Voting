"""Explicit source-only custody generations. No SQL, Docker or material generation.

Root/operator and independently reviewed release manifests are trust anchors.
This is not executable attestation, hardware rollback protection or a release
manager. Every entrypoint must hold the same gate before reading active state.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import runpy
from uuid import uuid4

from pydantic import SecretStr
from backend.crypto.credential_protocol import strict_json
from deployment.local_demo_policy import canonical, fingerprint, require, SERVICES
from deployment.local_runtime_custody import seal, unseal, validate_materials, Custody
from deployment.local_runtime_apps import key_ids
from scripts.local_demo_runtime import controller_lock

LIMIT = 2_000_000
HEX = re.compile(r'[0-9a-f]{64}')
EXCLUDED = {'.git','node_modules','.venv','.pytest_cache'}
SOURCE_CHANGES = {'deployment/evote-local-demo-plan.json','deployment/local_demo_policy.py',
    'deployment/local_runtime_processes.py','deployment/local_runtime_worker.py',
    'deployment/local_runtime_frontend.mjs','deployment/local_runtime_transition.py',
    'scripts/local_demo_transition.py','tests/test_guarded_frontend_startup.py',
    'tests/test_local_runtime_transition.py','docs/50-ubuntu-vm-runbook.md',
    'docs/51-source-only-transition.md','tests/test_runtime_review_corrections.py',
    'docs/52-reviewed-runtime-corrections.md',
    '.github/workflows/guarded-full-election-e2e.yml',
    'scripts/guarded_full_election_e2e.py','scripts/guarded_election_services.py',
    'scripts/guarded_release_integration.py','tests/test_release_compatibility.py',
    '.github/workflows/guarded-local-runtime.yml'}


def release_changes(old,new):
    changed={name for name in set(old['files'])|set(new['files']) if old['files'].get(name) != new['files'].get(name)}
    require(changed and changed <= SOURCE_CHANGES, 'SOURCE')


def digest(raw): return hashlib.sha256(raw).hexdigest()


def plan_json(raw):
    # Match historical load_public_plan's UTF-8-BOM support without changing the
    # exact archived bytes or weakening duplicate-field parsing.
    return strict_json(raw.removeprefix(b'\xef\xbb\xbf'))


def directory(path, *, private=False):
    """Descriptor walk from /; no symlinks, non-root or writable ancestors."""
    path=Path(path)
    require(os.name == 'posix' and os.geteuid() == 0 and path.is_absolute() and '..' not in path.parts, 'OWNERSHIP')
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in (None,*path.parts[1:]):
            if part is not None:
                child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                os.close(fd); fd=child
            value=os.fstat(fd)
            require(value.st_uid == 0 and not value.st_mode & 0o022, 'OWNERSHIP')
        if private: require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700, 'OWNERSHIP')
        return fd
    except BaseException: os.close(fd); raise


def read(path, limit=LIMIT):
    path=Path(path); parent=directory(path.parent)
    try:
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=parent)
        with os.fdopen(fd,'rb') as stream:
            value=os.fstat(stream.fileno())
            require(stat.S_ISREG(value.st_mode) and value.st_uid == 0 and value.st_nlink == 1
                and not value.st_mode & 0o022 and value.st_size <= limit, 'OWNERSHIP')
            raw=stream.read(limit+1); require(len(raw) <= limit, 'CONFIG')
            after=os.fstat(stream.fileno())
            require(all(getattr(after,k) == getattr(value,k) for k in
                ('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')), 'OWNERSHIP')
            return raw
    finally: os.close(parent)


def private_read(path, limit=132000):
    path=Path(path); fd=directory(path.parent,private=True); os.close(fd)
    raw=read(path,limit)
    require(stat.S_IMODE(path.lstat().st_mode) == 0o600, 'OWNERSHIP')
    return raw


def identity(root, revision):
    """Public review manifest. Excluded dependencies still need ownership checks.

    Reviewer must independently compare this manifest with the approved commit
    or snapshot. A revision label alone is deliberately not treated as proof.
    """
    root=Path(root); fd=directory(root); os.close(fd)
    bootstrap=Path(__file__).resolve().parents[1]/'scripts/local_demo_transition.py'
    runpy.run_path(str(bootstrap),run_name='_evote_bootstrap')['clean_source'](root)
    require(re.fullmatch('[0-9a-f]{40}',revision) is not None, 'SOURCE')
    files={}
    for folder,names,entries in os.walk(root,followlinks=False):
        names[:]=sorted(n for n in names if n not in EXCLUDED)
        for name in names:
            fd=directory(Path(folder)/name); os.close(fd)
        for name in sorted(entries):
            path=Path(folder)/name
            if path.is_symlink():
                require(False,'SOURCE')
            files[path.relative_to(root).as_posix()]=digest(read(path))
    require(files and len(files) < 10000, 'SOURCE')
    return dict(root=str(root),revision=revision,files=files)


PROBE = """import json,sys,runpy
from pathlib import Path
runpy.run_path(sys.argv[1],run_name='_evote_bootstrap')['clean_source'](Path(sys.argv[2]))
sys.dont_write_bytecode=True
sys.path.insert(0,sys.argv[2])
from deployment.local_demo_policy import validate_plan,build_plan
from scripts.local_demo_preflight import load_public_plan
from scripts.local_demo_runtime import contract
from deployment.local_runtime_processes import verify_repository,verify_binary
verify_repository()
from deployment.local_demo_policy import ROOT as actual_root
from scripts.local_demo_runtime import ROOT as runtime_root
assert actual_root == Path(sys.argv[2]) and runtime_root == actual_root
op=sys.argv[3]
if op=='build': value=build_plan(json.load(sys.stdin))
else:
 p=load_public_plan(sys.argv[4]); value=p
 if op in ('contract','guest','observe-boot'):
  value,_=contract(sys.argv[5],p)
  for name in ('python','node','signer'): verify_binary(value[name],value[name+'_digest'])
  if op=='guest':
   from deployment.local_runtime_boundary import verify_vm,Approval
   verify_vm(p,Approval(**value['approval']))
  if op=='observe-boot':
   from deployment.local_runtime_boundary import verify_vm,Approval
   fresh=dict(value['approval']); fresh['boot_id']=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
   verify_vm(p,Approval(**fresh)); value=fresh
print(json.dumps(value,sort_keys=True,separators=(',',':')))
"""


def probe(release, python, operation, plan=None, runtime=None, identifiers=None):
    # Verify bytes BEFORE executing the selected release. No private payload is
    # ever sent to a release subprocess. Old plan is validated by OLD source.
    require(identity(release['root'],release['revision']) == release, 'SOURCE')
    bootstrap=Path(__file__).resolve().parents[1]/'scripts/local_demo_transition.py'
    args=[str(python),'-I','-B','-c',PROBE,str(bootstrap),release['root'],operation]
    if plan is not None: args.append(str(plan))
    if runtime is not None: args.append(str(runtime))
    result=subprocess.run(args,input=None if identifiers is None else canonical(identifiers),
        capture_output=True,timeout=30,cwd=release['root'],
        env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8'})
    require(result.returncode == 0 and len(result.stdout) <= LIMIT, 'SOURCE')
    value=strict_json(result.stdout)
    require(identity(release['root'],release['revision']) == release, 'SOURCE')
    return value


def guest_check(release,python,plan_path,runtime_path):
    # Guest approval also validates the plan: it MUST run under that generation's
    # source, never the bridge's current validator against a historical plan.
    return probe(release,python,'guest',plan_path,runtime_path)


def observe_boot(release,python,plan_path,runtime_path):
    return probe(release,python,'observe-boot',plan_path,runtime_path)


def source_only(old,new):
    require(type(old) is dict and type(new) is dict and set(old) == set(new), 'CONFIG')
    require(old.get('source_digest') != new.get('source_digest'), 'SOURCE')
    require(HEX.fullmatch(new['source_digest']) is not None, 'SOURCE')
    require(canonical({k:v for k,v in old.items() if k != 'source_digest'}) ==
        canonical({k:v for k,v in new.items() if k != 'source_digest'}), 'IDENTITY')


def contract_only(old,new,custody,new_digest):
    expected=json.loads(canonical(old)); expected['custody_directory']=str(custody)
    expected['approval']['plan_digest']=new_digest
    require(canonical(new) == canonical(expected), 'IDENTITY')


def boot_only(old,new,custody,new_boot):
    require(type(new_boot) is str and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',new_boot), 'IDENTITY')
    require(old['approval']['boot_id'] != new_boot,'IDENTITY')
    expected=json.loads(canonical(old)); expected['custody_directory']=str(custody)
    expected['approval']['boot_id']=new_boot
    require(canonical(new) == canonical(expected),'IDENTITY')


def public_exports(registry,payload,plan):
    public=Custody.public_inventory(payload); ids=key_ids(plan)
    trust=dict(authority=public['manifest_signing']['pin'],evidence=public['evidence_signing']['pin'],
        evidence_key_id=ids['evidence'],publication=public['publication_signing']['pin'],publication_key_id=ids['publication'])
    require(strict_json(private_read(Path(registry)/'public-trust.json')) == trust,'IDENTITY')
    require(strict_json(private_read(Path(registry)/'public-key-fingerprints.json')) == public,'IDENTITY')


def runtime_command(arguments,runtime):
    """Match actual launch argv, not shell text mentioning a source filename."""
    if not arguments: return False
    basename=lambda value:value.rsplit(b'/',1)[-1]
    executable=basename(arguments[0])
    if arguments[0] == runtime['signer'].encode() or executable == b'ra-credential-signer': return True
    python_scripts={b'local_runtime_relay_worker.py',b'local_demo_runtime.py'}
    python_modules={b'deployment.local_runtime_worker',b'scripts.local_demo_runtime'}
    if executable.startswith(b'python'):
        index=1
        while index < len(arguments):
            value=arguments[index]
            if value == b'-c': return False
            if value == b'-m': return index+1 < len(arguments) and arguments[index+1] in python_modules
            if value in {b'-X',b'-W',b'--check-hash-based-pycs'}: index+=2; continue
            if value.startswith(b'-'): index+=1; continue
            return basename(value) in python_scripts
        return False
    if executable in {b'node',b'nodejs'}:
        for value in arguments[1:]:
            if value in {b'-e',b'--eval'}: return False
            if value.startswith(b'-'): continue
            return basename(value) in {b'local_runtime_frontend.mjs',b'vite.js'}
    return False


def quiescent(runtime):
    ports={entry['port'] for entry in SERVICES.values()}|{55432,55433}
    for name in ('tcp','tcp6'):
        for line in Path('/proc/net',name).read_text().splitlines()[1:]:
            fields=line.split()
            require(fields[3] != '0A' or int(fields[1].split(':')[1],16) not in ports, 'LIFECYCLE')
    # Absence of listeners is insufficient: refuse orphan workers/signers/Vite.
    for path in Path('/proc').iterdir():
        if not path.name.isdigit() or int(path.name) == os.getpid(): continue
        try:
            arguments=[part for part in (path/'cmdline').read_bytes().split(b'\0') if part]
            status=(path/'status').read_text()
        except FileNotFoundError: continue
        uid=int(next(line.split()[1] for line in status.splitlines() if line.startswith('Uid:')))
        service_uids={pair[0] for pair in runtime['accounts'].values()}|{pair[0] for pair in runtime['relay_accounts'].values()}
        require(uid not in service_uids,'LIFECYCLE')
        require(not runtime_command(arguments,runtime), 'LIFECYCLE')


class Generations:
    def __init__(self, root, registry):
        self.root,self.registry=Path(root),Path(registry)
        require(self.root != self.registry and not self.root.is_relative_to(self.registry)
            and not self.registry.is_relative_to(self.root), 'OWNERSHIP')
        self.fd=directory(self.root,private=True)
        fd=directory(self.registry,private=True); os.close(fd)

    def close(self): os.close(self.fd)

    def ensure_root(self):
        current=directory(self.root,private=True)
        try:
            original=os.fstat(self.fd); observed=os.fstat(current)
            require((original.st_dev,original.st_ino) == (observed.st_dev,observed.st_ino),'OWNERSHIP')
        finally: os.close(current)

    @contextmanager
    def locked(self, *, controller=True):
        import fcntl
        parent=directory(self.registry,private=True)
        fd=os.open('generation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600,dir_fd=parent)
        control=None
        try:
            value=os.fstat(fd)
            require(value.st_uid == 0 and stat.S_ISREG(value.st_mode) and value.st_nlink == 1
                and stat.S_IMODE(value.st_mode) == 0o600, 'OWNERSHIP')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if controller: control=controller_lock(self.registry)
            yield fd
        finally:
            if control is not None: os.close(control)
            os.close(fd); os.close(parent)

    def write(self, path, raw):
        self.ensure_root()
        require(len(raw) <= LIMIT, 'CONFIG')
        path=Path(path); parent=directory(path.parent,private=True)
        try:
            fd=os.open(path.name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=parent)
            with os.fdopen(fd,'wb') as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            os.fsync(parent)
        finally: os.close(parent)

    def new(self,name=None):
        self.ensure_root()
        name=uuid4().hex if name is None else name
        require(type(name) is str and re.fullmatch('[0-9a-f]{32}',name),'CONFIG')
        os.mkdir(name,0o700,dir_fd=self.fd); os.fsync(self.fd)
        return name,self.root/name

    def path(self,name):
        self.ensure_root()
        require(type(name) is str and re.fullmatch('[0-9a-f]{32}',name) is not None,'CONFIG')
        path=self.root/name; fd=directory(path,private=True); os.close(fd)
        return path

    def active(self):
        value=strict_json(private_read(self.root/'active.json',4096))
        require(set(value) == {'generation','descriptor'}, 'CONFIG')
        descriptor=self.check(value['generation'])
        require(digest(read(self.path(value['generation'])/'ready.json')) == value['descriptor'], 'IDENTITY')
        return value['generation'],descriptor

    def check(self,name,_seen=()):
        require(name not in _seen and len(_seen) < 32,'LIFECYCLE')
        seen=(*_seen,name)
        path=self.path(name); descriptor=strict_json(private_read(path/'ready.json'))
        require(set(descriptor) == {'release','plan_digest','profile','files','parent','authorization','derived_from','boot'}, 'CONFIG')
        require(set(descriptor['files']) == {'evote-local-demo-plan.json','evote-local-runtime.json',
            'original-runtime.json','original-plan.json','base-runtime.json','custody.enc'}, 'CONFIG')
        plan=plan_json(private_read(path/'evote-local-demo-plan.json'))
        leaf='evote-local-'+plan['identifiers']['profile'].replace('-','')
        for relative,expected in descriptor['files'].items():
            file=path/leaf/'custody.enc' if relative == 'custody.enc' else path/relative
            require(digest(private_read(file)) == expected, 'IDENTITY')
        require(fingerprint(plan) == descriptor['plan_digest'] and plan['identifiers']['profile'] == descriptor['profile'], 'IDENTITY')
        runtime=strict_json(private_read(path/'evote-local-runtime.json'))
        original=strict_json(private_read(path/'original-runtime.json'))
        base=strict_json(private_read(path/'base-runtime.json'))
        if descriptor['derived_from'] is not None:
            origin=self.check(descriptor['derived_from'],seen)
            boot=descriptor['boot']; require(type(boot) is dict and set(boot) == {'old_boot','new_boot','generation'},'CONFIG')
            require(boot['generation'] == descriptor['derived_from'] and base['approval']['boot_id'] == boot['old_boot'],'IDENTITY')
            boot_only(base,runtime,path/leaf,boot['new_boot'])
            require(descriptor['parent'] == origin['parent'] and canonical(descriptor['release']) == canonical(origin['release']),'IDENTITY')
            for key in ('original-runtime.json','original-plan.json','evote-local-demo-plan.json','custody.enc'):
                require(descriptor['files'][key] == origin['files'][key],'IDENTITY')
            require(descriptor['files']['base-runtime.json'] == origin['files']['evote-local-runtime.json'],'IDENTITY')
            auth=descriptor['authorization']
            require(auth['action'] == 'REAPPROVE_BOOT' and auth['old_generation'] == descriptor['derived_from']
                and auth['new_generation'] == name and auth['old_boot'] == boot['old_boot'] and auth['new_boot'] == boot['new_boot']
                and auth['contract'] == digest(canonical(runtime)) and auth['guest'] == runtime['approval']
                and auth['old_plan'] == descriptor['plan_digest'] == auth['new_plan'],'APPROVAL_REQUIRED')
        else:
            require(descriptor['boot'] is None,'CONFIG')
            contract_only(base,runtime,path/leaf,descriptor['plan_digest'])
            if descriptor['parent'] is None:
                require(descriptor['files']['base-runtime.json'] == descriptor['files']['original-runtime.json']
                    and descriptor['files']['original-plan.json'] == descriptor['files']['evote-local-demo-plan.json']
                    and descriptor['authorization']['action'] in {'ENROLL','ENROLL_STALE'},'IDENTITY')
            else:
                parent=self.check(descriptor['parent'],seen)
                require(descriptor['files']['base-runtime.json'] == parent['files']['evote-local-runtime.json'],'IDENTITY')
                for key in ('original-runtime.json','original-plan.json'):
                    require(descriptor['files'][key] == parent['files'][key],'IDENTITY')
                old=plan_json(private_read(self.path(descriptor['parent'])/'evote-local-demo-plan.json'))
                source_only(old,plan); release_changes(parent['release'],descriptor['release'])
        require(runtime['custody_directory'] == str(path/leaf) and runtime['registry_directory'] == str(self.registry), 'IDENTITY')
        require(runtime['approval']['plan_digest'] == descriptor['plan_digest'], 'IDENTITY')
        return descriptor

    def request(self,action,old,new,release,contract):
        return dict(action=action,old_plan=fingerprint(old),new_plan=fingerprint(new),
            profile=old['identifiers']['profile'],release=digest(canonical(release)),
            contract=digest(canonical(contract)),guest=contract['approval'])

    def describe(self,action,python,*,release=None,plan_path=None,runtime_path=None,name=None,host_review=None):
        """Same checks and request structure as mutation; contains public data only."""
        if action in {'ENROLL','ENROLL_STALE'}:
            plan=probe(release,python,'validate',plan_path)
            runtime=probe(release,python,'contract',plan_path,runtime_path)
            request=self.request(action,plan,plan,release,runtime)
            if action == 'ENROLL_STALE':
                require(host_review == runtime['approval']['host_review'],'APPROVAL_REQUIRED')
                request['observed_guest']=self.current_boot(release,python,plan_path,runtime_path,runtime)
                require(request['observed_guest']['boot_id'] != runtime['approval']['boot_id'],'IDENTITY')
                request['current_host_review']=host_review
            return request
        active,old_descriptor=self.active(); _,old,runtime=self.verify(active,python)
        if action == 'PREPARE':
            release_changes(old_descriptor['release'],release)
            new=probe(release,python,'build',identifiers=old['identifiers']); source_only(old,new)
            return self.request(action,old,new,dict(old=old_descriptor['release'],new=release),runtime)
        target,new,runtime=self.verify(name,python)
        value=self.request(action,old,new,dict(old=old_descriptor['release'],new=target['release']),runtime)
        value.update(old_generation=active,new_generation=name,
            old_contract=digest(private_read(self.path(active)/'evote-local-runtime.json')),
            descriptor=digest(private_read(self.path(name)/'ready.json')))
        return value

    def authorize(self,request,confirmation):
        require(confirmation == request['action']+' '+digest(canonical(request)), 'APPROVAL_REQUIRED')

    def stage(self,release,plan_raw,runtime_raw,blob,*,parent,authorization,original_plan=None,
              original_runtime=None,derived_from=None,boot=None,name=None):
        require(not self.root.is_relative_to(Path(release['root'])), 'OWNERSHIP')
        name,path=self.new(name); plan=plan_json(plan_raw); base=strict_json(runtime_raw)
        leaf=path/('evote-local-'+plan['identifiers']['profile'].replace('-',''))
        os.mkdir(leaf,0o700); fd=directory(path,private=True); os.fsync(fd); os.close(fd)
        runtime=json.loads(canonical(base)); runtime['custody_directory']=str(leaf)
        runtime['approval']['plan_digest']=fingerprint(plan)
        if boot is not None: runtime['approval']['boot_id']=boot['new_boot']
        require(runtime['registry_directory'] == str(self.registry),'IDENTITY')
        if boot is None: contract_only(base,runtime,leaf,fingerprint(plan))
        else: boot_only(base,runtime,leaf,boot['new_boot'])
        values={'evote-local-demo-plan.json':plan_raw,'evote-local-runtime.json':canonical(runtime),
            'original-runtime.json':runtime_raw if original_runtime is None else original_runtime,
            'base-runtime.json':runtime_raw,'original-plan.json':plan_raw if original_plan is None else original_plan,'custody.enc':blob}
        for relative,raw in values.items(): self.write(leaf/relative if relative == 'custody.enc' else path/relative,raw)
        descriptor=dict(release=release,plan_digest=fingerprint(plan),profile=plan['identifiers']['profile'],
            files={k:digest(v) for k,v in values.items()},parent=parent,authorization=authorization,derived_from=derived_from,boot=boot)
        self.write(path/'ready.json',canonical(descriptor))
        self.check(name)
        return name

    def select(self,name):
        self.ensure_root()
        self.check(name)
        pointer=canonical(dict(generation=name,descriptor=digest(read(self.path(name)/'ready.json'))))
        temp=self.root/('selector-'+uuid4().hex+'.json')
        self.write(temp,pointer)
        # Never remove/replace the lock inode, any generation or existing vault.
        os.replace(temp.name,'active.json',src_dir_fd=self.fd,dst_dir_fd=self.fd)
        os.fsync(self.fd)

    def audit(self,event,name,request=None):
        # Exclusive event files avoid torn append tails; selector is authority.
        self.write(self.root/('event-'+uuid4().hex+'.json'),canonical(dict(event=event,generation=name,authorization=request)))

    def verify(self,name,python,*,live=True):
        descriptor=self.check(name); path=self.path(name)
        require(not self.root.is_relative_to(Path(descriptor['release']['root'])), 'OWNERSHIP')
        plan=probe(descriptor['release'],python,'validate',path/'evote-local-demo-plan.json')
        runtime=probe(descriptor['release'],python,'contract',path/'evote-local-demo-plan.json',path/'evote-local-runtime.json')
        require(runtime['registry_directory'] == str(self.registry) and runtime['python'] == str(python), 'IDENTITY')
        if live: guest_check(descriptor['release'],python,path/'evote-local-demo-plan.json',path/'evote-local-runtime.json')
        return descriptor,plan,runtime

    def enroll(self,release,plan_path,runtime_path,python,password,confirmation,*,stale=False,host_review=None):
        require(not (self.root/'active.json').exists() and not (self.root/'active.json').is_symlink(), 'LIFECYCLE')
        require(not any(self.root.iterdir()),'LIFECYCLE')
        plan=probe(release,python,'validate',plan_path)
        runtime=probe(release,python,'contract',plan_path,runtime_path)
        require(runtime['python'] == str(python),'IDENTITY')
        if stale:
            observed=self.current_boot(release,python,plan_path,runtime_path,runtime)
            require(observed['boot_id'] != runtime['approval']['boot_id'],'IDENTITY')
        else: guest_check(release,python,plan_path,runtime_path)
        quiescent(runtime)
        custody=Path(runtime['custody_directory'])
        require(custody.name == 'evote-local-'+plan['identifiers']['profile'].replace('-','')
            and not custody.is_relative_to(Path(release['root'])), 'OWNERSHIP')
        request=self.request('ENROLL_STALE' if stale else 'ENROLL',plan,plan,release,runtime)
        if stale:
            require(host_review == runtime['approval']['host_review'],'APPROVAL_REQUIRED')
            request['observed_guest']=observed; request['current_host_review']=host_review
        self.authorize(request,confirmation)
        blob=private_read(Path(runtime['custody_directory'])/'custody.enc')
        payload=unseal(plan,blob,password); validate_materials(payload)
        public_exports(self.registry,payload,plan)
        require(plan_json(read(plan_path,32768)) == plan and strict_json(read(runtime_path,32768)) == runtime,'IDENTITY')
        name=self.stage(release,read(plan_path,32768),read(runtime_path,32768),blob,parent=None,authorization=request)
        self.verify(name,python,live=not stale)
        if stale:
            self.write(self.root/'pending-enrollment.json',canonical(dict(generation=name,descriptor=digest(read(self.path(name)/'ready.json')))))
            self.audit('STALE_ENROLLED',name,request)
        else: self.select(name); self.audit('ENROLLED',name,request)
        return name

    def prepare(self,release,python,password,confirmation):
        active,_=self.active(); _,old,runtime=self.verify(active,python); quiescent(runtime)
        release_changes(self.check(active)['release'],release)
        new=probe(release,python,'build',identifiers=old['identifiers']); source_only(old,new)
        request=self.request('PREPARE',old,new,dict(old=self.check(active)['release'],new=release),runtime)
        self.authorize(request,confirmation)
        old_blob=private_read(Path(runtime['custody_directory'])/'custody.enc')
        payload=unseal(old,old_blob,password); validate_materials(payload)
        public_exports(self.registry,payload,old)
        blob=seal(new,payload,password)
        recovered=unseal(new,blob,password); validate_materials(recovered)
        require(canonical(payload) == canonical(recovered),'IDENTITY')
        require(Custody.public_inventory(payload) == Custody.public_inventory(recovered)
            and key_ids(old) == key_ids(new), 'IDENTITY')
        name=self.stage(release,canonical(new),read(self.path(active)/'evote-local-runtime.json'),blob,
            parent=active,authorization=request,original_plan=private_read(self.path(active)/'original-plan.json'),
            original_runtime=private_read(self.path(active)/'original-runtime.json'))
        self.verify(name,python)
        self.audit('PREPARED',name,request)
        return name

    def boot_origin(self,name):
        for _ in range(32):
            descriptor=self.check(name)
            if descriptor['derived_from'] is None: return name
            name=descriptor['derived_from']
        require(False,'LIFECYCLE')

    def rollback_target(self,active,target):
        parent=self.check(active)['parent']
        return parent is not None and self.boot_origin(parent) == self.boot_origin(target)

    def current_boot(self,release,python,plan_path,runtime_path,runtime):
        observed=observe_boot(release,python,plan_path,runtime_path)
        require(type(observed) is dict and set(observed) == set(runtime['approval']),'IDENTITY')
        expected=dict(runtime['approval']); expected['boot_id']=observed['boot_id']
        require(canonical(observed) == canonical(expected),'IDENTITY')
        return observed

    def boot_request(self,python,*,target=None,new_generation=None,host_review=None):
        selector=self.root/'active.json'
        if selector.exists() or selector.is_symlink():
            active,active_descriptor=self.active(); initial=False
        else:
            # Missing/corrupt ordinary selectors never become a boot-selection
            # override. Only explicit, never-selected stale enrollment can seed.
            require(target is not None and not (self.root/'enrollment-locked.json').exists()
                and not (self.root/'enrollment-locked.json').is_symlink(),'LIFECYCLE')
            pending=strict_json(private_read(self.root/'pending-enrollment.json',4096))
            require(set(pending) == {'generation','descriptor'} and pending['generation'] == target,'IDENTITY')
            active=target; active_descriptor=self.check(active); initial=True
            require(active_descriptor['authorization']['action'] == 'ENROLL_STALE'
                and active_descriptor['parent'] is None and active_descriptor['derived_from'] is None
                and pending['descriptor'] == digest(read(self.path(active)/'ready.json')),'IDENTITY')
        target=active if target is None else target
        require(target == active or self.rollback_target(active,target),'LIFECYCLE')
        # Deliberately structural only until a fresh contract exists; normal
        # verify/launch/prepare/recover/switch still require live approval.
        target_runtime=strict_json(private_read(self.path(target)/'evote-local-runtime.json'))
        quiescent(target_runtime)
        if target != active: self.verify(active,python,live=False)
        descriptor,plan,runtime=self.verify(target,python,live=False)
        quiescent(runtime)
        require(host_review == runtime['approval']['host_review'],'APPROVAL_REQUIRED')
        path=self.path(target)
        observed=self.current_boot(descriptor['release'],python,path/'evote-local-demo-plan.json',path/'evote-local-runtime.json',runtime)
        name=uuid4().hex if new_generation is None else new_generation
        require(type(name) is str and re.fullmatch('[0-9a-f]{32}',name),'CONFIG')
        require(not (self.root/name).exists() and not (self.root/name).is_symlink(),'LIFECYCLE')
        candidate=json.loads(canonical(runtime)); candidate['approval']=observed
        candidate['custody_directory']=str(self.root/name/('evote-local-'+plan['identifiers']['profile'].replace('-','')))
        boot_only(runtime,candidate,Path(candidate['custody_directory']),observed['boot_id'])
        request=self.request('REAPPROVE_BOOT',plan,plan,descriptor['release'],candidate)
        request.update(old_generation=target,new_generation=name,active_generation=active,
            active_descriptor=digest(read(self.path(active)/'ready.json')),old_contract=digest(canonical(runtime)),
            old_boot=runtime['approval']['boot_id'],new_boot=observed['boot_id'],current_host_review=host_review,initial=initial)
        return request

    def reapprove_boot(self,python,request,confirmation):
        expected=self.boot_request(python,target=request['old_generation'],new_generation=request['new_generation'],
            host_review=request['current_host_review'])
        require(canonical(request) == canonical(expected),'APPROVAL_REQUIRED')
        self.authorize(expected,confirmation)
        target=request['old_generation']; path=self.path(target)
        descriptor,plan,runtime=self.verify(target,python,live=False)
        # No decryption, seal, key generation or passphrase is involved. Exact
        # plan/ciphertext bytes are copied and checked against the source record.
        name=self.stage(descriptor['release'],private_read(path/'evote-local-demo-plan.json'),
            private_read(path/'evote-local-runtime.json'),private_read(Path(runtime['custody_directory'])/'custody.enc'),
            parent=descriptor['parent'],authorization=request,original_plan=private_read(path/'original-plan.json'),
            original_runtime=private_read(path/'original-runtime.json'),derived_from=target,
            boot=dict(old_boot=request['old_boot'],new_boot=request['new_boot'],generation=target),name=request['new_generation'])
        self.verify(name,python)  # Full selected-release live validation, no exception.
        if target == request['active_generation']:
            if request['initial']:
                self.write(self.root/'enrollment-locked.json',canonical(dict(generation=name)))
            self.select(name); self.audit('BOOT_REAPPROVED',name,request)
        else:
            self.audit('BOOT_TARGET_PREPARED',name,request)  # Rollback needs separate authorization.
        return name

    def switch(self,name,python,password,confirmation,*,rollback=False):
        active,_=self.active(); _,old,_=self.verify(active,python)
        descriptor,new,runtime=self.verify(name,python); quiescent(runtime)
        if rollback:
            require(self.rollback_target(active,name),'LIFECYCLE')
            source_only(new,old)
            release_changes(descriptor['release'],self.check(active)['release'])
        else:
            require(descriptor['parent'] == active,'LIFECYCLE'); source_only(old,new)
            release_changes(self.check(active)['release'],descriptor['release'])
        require(private_read(self.path(active)/'original-runtime.json') == private_read(self.path(name)/'original-runtime.json'), 'IDENTITY')
        request=self.request('ROLLBACK' if rollback else 'ACTIVATE',old,new,
            dict(old=self.check(active)['release'],new=descriptor['release']),runtime)
        request.update(old_generation=active,new_generation=name,
            old_contract=digest(private_read(self.path(active)/'evote-local-runtime.json')),
            descriptor=digest(private_read(self.path(name)/'ready.json')))
        self.authorize(request,confirmation)
        _,_,old_runtime=self.verify(active,python)
        left=unseal(old,private_read(Path(old_runtime['custody_directory'])/'custody.enc'),password)
        right=unseal(new,private_read(Path(runtime['custody_directory'])/'custody.enc'),password)
        validate_materials(left); validate_materials(right)
        require(canonical(left) == canonical(right),'IDENTITY')
        public_exports(self.registry,right,new)
        # No SQL or election-state mutation. Deployment compatibility approval
        # covers same migrations/protocols; unknown source changes are not allowed.
        self.select(name); self.audit('ROLLED_BACK' if rollback else 'ACTIVATED',name,request)

    def recover(self,python):
        name,_=self.active(); _,_,runtime=self.verify(name,python); quiescent(runtime)
        self.audit('RECONCILED',name)
        return name

    def launch(self,python,gate_fd):
        # Caller holds generation gate, NOT controller.lock: historical child
        # acquires that same existing lock itself. Gate held until child exits.
        name,_=self.active(); descriptor,_,_=self.verify(name,python)
        path=self.path(name)
        command=[str(python),'-I','-B',str(Path(descriptor['release']['root'])/'scripts/local_demo_runtime.py'),
            'run','--public-plan',str(path/'evote-local-demo-plan.json'),
            '--public-runtime',str(path/'evote-local-runtime.json')]
        return managed_child(command,descriptor['release']['root'],gate_fd=gate_fd)


def managed_child(command,cwd,*,gate_fd=None):
    """Keep the gate owner alive until the exact child is reaped, even on Ctrl+C.

    No subprocess.run KeyboardInterrupt short-wait escape, numeric PID signalling
    or process-group kill. No SIGKILL or automatic cleanup of descendants.
    """
    import signal
    child=None; pidfd=None; pending=[]; previous={}
    def forward(signum,_frame):
        if pidfd is None: pending.append(signum)
        else:
            try: signal.pidfd_send_signal(pidfd,signum)
            except ProcessLookupError: pass
    try:
        for signum in (signal.SIGINT,signal.SIGTERM):
            previous[signum]=signal.signal(signum,forward)
        child=subprocess.Popen(command,cwd=cwd,start_new_session=True,
            pass_fds=() if gate_fd is None else (gate_fd,),
            env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8'})
        pidfd=os.pidfd_open(child.pid)
        for signum in pending: forward(signum,None)
        return child.wait()
    finally:
        # A failure acquiring pidfd does not grant permission to abandon a live
        # child or release the generation gate. Operator intervention may be needed.
        if child is not None:
            while child.poll() is None:
                try: child.wait()
                except KeyboardInterrupt: forward(signal.SIGINT,None)
        if pidfd is not None: os.close(pidfd)
        for signum,handler in previous.items(): signal.signal(signum,handler)
