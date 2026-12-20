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
from deployment.local_demo_policy import canonical, fingerprint, require, SERVICES, CODES, ReviewRefused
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



# Finite reviewed source-site identifiers; semantic labels distinguish quiescence guards.
REFUSAL_CHECKS = frozenset({
    'active_check_1', 'active_guard_1', 'active_guard_2', 'authorize_guard_1',
    'boot_only_guard_1', 'boot_only_guard_2', 'boot_only_guard_3', 'boot_origin_check_1',
    'boot_request_active_6', 'boot_request_boot_only_5', 'boot_request_current_boot_4', 'boot_request_guard_1',
    'boot_request_guard_2', 'boot_request_guard_3', 'boot_request_guard_4', 'boot_request_guard_5',
    'boot_request_guard_6', 'boot_request_guard_7', 'boot_request_quiescent_1', 'boot_request_quiescent_3',
    'boot_request_verify_2', 'check_boot_only_2', 'check_check_1', 'check_check_4',
    'check_contract_only_3', 'check_guard_1', 'check_guard_10', 'check_guard_11',
    'check_guard_12', 'check_guard_13', 'check_guard_14', 'check_guard_15',
    'check_guard_16', 'check_guard_2', 'check_guard_3', 'check_guard_4',
    'check_guard_5', 'check_guard_6', 'check_guard_7', 'check_guard_8',
    'check_guard_9', 'check_source_only_5', 'contract_only_guard_1', 'current_boot_observe_boot_1',
    'describe_active_1', 'describe_current_boot_6', 'describe_guard_1', 'describe_guard_2',
    'describe_probe_3', 'describe_probe_4', 'describe_probe_5', 'describe_verify_2',
    'directory_guard_1', 'directory_guard_2', 'enroll_audit_11', 'enroll_authorize_4',
    'enroll_current_boot_10', 'enroll_guard_1', 'enroll_guard_2', 'enroll_guard_3',
    'enroll_guard_4', 'enroll_guard_5', 'enroll_guard_6', 'enroll_guard_7',
    'enroll_probe_1', 'enroll_probe_2', 'enroll_public_exports_7', 'enroll_quiescent_3',
    'enroll_stage_8', 'enroll_unseal_5', 'enroll_validate_materials_6', 'enroll_verify_9',
    'guest_check_probe_1', 'identity_guard_1', 'identity_guard_2', 'identity_guard_3',
    'launch_active_1', 'new_guard_1', 'observe_boot_probe_1', 'path_guard_1',
    'prepare_active_1', 'prepare_audit_12', 'prepare_authorize_3', 'prepare_guard_1',
    'prepare_guard_2', 'prepare_probe_2', 'prepare_public_exports_6', 'prepare_seal_7',
    'prepare_stage_10', 'prepare_unseal_4', 'prepare_unseal_8', 'prepare_validate_materials_5',
    'prepare_validate_materials_9', 'prepare_verify_11', 'private_read_guard_1', 'probe_guard_1',
    'probe_guard_2', 'probe_guard_3', 'public_exports_guard_1', 'public_exports_guard_2',
    'quiescence_listener', 'quiescence_live_service_uid', 'quiescence_runtime_command', 'read_guard_1',
    'read_guard_2', 'reapprove_boot_audit_7', 'reapprove_boot_authorize_2', 'reapprove_boot_boot_request_1',
    'reapprove_boot_guard_1', 'reapprove_boot_select_6', 'reapprove_boot_stage_4', 'reapprove_boot_verify_3',
    'reapprove_boot_verify_5', 'recover_active_1', 'recover_audit_2', 'select_check_1',
    'source_only_guard_1', 'source_only_guard_2', 'source_only_guard_3', 'source_only_guard_4',
    'stage_check_1', 'stage_guard_1', 'stage_guard_2', 'switch_active_1',
    'switch_authorize_3', 'switch_guard_1', 'switch_guard_2', 'switch_guard_3',
    'switch_guard_4', 'switch_public_exports_9', 'switch_select_10', 'switch_source_only_11',
    'switch_unseal_5', 'switch_unseal_6', 'switch_validate_materials_7', 'switch_validate_materials_8',
    'switch_verify_2', 'switch_verify_4', 'verify_check_1', 'verify_guard_1',
    'verify_guard_2', 'verify_probe_2', 'verify_probe_3', 'write_guard_1',
})
PROBE_CHECKS = frozenset({'bootstrap','imports','repository','root_binding','plan_build',
    'plan_load','runtime_contract','executable_python','executable_node','executable_signer','guest','boot','output'})

@contextmanager
def diagnostic_check(identifier):
    try:
        yield
    except ReviewRefused as error:
        existing=getattr(error,'transition_check',None)
        if type(existing) is not str or existing not in REFUSAL_CHECKS:
            error.transition_check=identifier if type(identifier) is str and identifier in REFUSAL_CHECKS else 'unknown'
        raise


def refusal_details(error):
    code=getattr(error,'code',None);check=getattr(error,'transition_check',None)
    child=getattr(error,'probe_check',None);child_code=getattr(error,'probe_code',None)
    return dict(refusal_code=code if type(code) is str and code in CODES else 'UNKNOWN',
        check=check if type(check) is str and check in REFUSAL_CHECKS else 'unknown',
        probe_check=child if type(child) is str and child in PROBE_CHECKS else 'unknown',
        probe_code=child_code if type(child_code) is str and child_code in CODES else 'UNKNOWN')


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
    with diagnostic_check('directory_guard_1'):
        require(os.name == 'posix' and os.geteuid() == 0 and path.is_absolute() and '..' not in path.parts, 'OWNERSHIP')
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in (None,*path.parts[1:]):
            if part is not None:
                child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                os.close(fd); fd=child
            value=os.fstat(fd)
            with diagnostic_check('directory_guard_2'):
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
            with diagnostic_check('read_guard_1'):
                require(stat.S_ISREG(value.st_mode) and value.st_uid == 0 and value.st_nlink == 1
                    and not value.st_mode & 0o022 and value.st_size <= limit, 'OWNERSHIP')
            raw=stream.read(limit+1); require(len(raw) <= limit, 'CONFIG')
            after=os.fstat(stream.fileno())
            with diagnostic_check('read_guard_2'):
                require(all(getattr(after,k) == getattr(value,k) for k in
                    ('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')), 'OWNERSHIP')
            return raw
    finally: os.close(parent)


def private_read(path, limit=132000):
    path=Path(path); fd=directory(path.parent,private=True); os.close(fd)
    raw=read(path,limit)
    with diagnostic_check('private_read_guard_1'):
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
    with diagnostic_check('identity_guard_1'):
        require(re.fullmatch('[0-9a-f]{40}',revision) is not None, 'SOURCE')
    files={}
    for folder,names,entries in os.walk(root,followlinks=False):
        names[:]=sorted(n for n in names if n not in EXCLUDED)
        for name in names:
            fd=directory(Path(folder)/name); os.close(fd)
        for name in sorted(entries):
            path=Path(folder)/name
            if path.is_symlink():
                with diagnostic_check('identity_guard_3'):
                    require(False,'SOURCE')
            files[path.relative_to(root).as_posix()]=digest(read(path))
    with diagnostic_check('identity_guard_2'):
        require(files and len(files) < 10000, 'SOURCE')
    return dict(root=str(root),revision=revision,files=files)


PROBE = """import json,sys
stage='bootstrap'
try:
 import json,sys,runpy
 from pathlib import Path
 stage='bootstrap'
 runpy.run_path(sys.argv[1],run_name='_evote_bootstrap')['clean_source'](Path(sys.argv[2]))
 sys.dont_write_bytecode=True
 sys.path.insert(0,sys.argv[2])
 stage='imports'
 from deployment.local_demo_policy import validate_plan,build_plan
 from scripts.local_demo_preflight import load_public_plan
 from scripts.local_demo_runtime import contract
 from deployment.local_runtime_processes import verify_repository,verify_binary
 stage='repository'
 verify_repository()
 stage='imports'
 from deployment.local_demo_policy import ROOT as actual_root
 from scripts.local_demo_runtime import ROOT as runtime_root
 stage='root_binding'
 assert actual_root == Path(sys.argv[2]) and runtime_root == actual_root
 op=sys.argv[3]
 stage='plan_build'
 if op=='build': value=build_plan(json.load(sys.stdin))
 else:
  stage='plan_load'
  p=load_public_plan(sys.argv[4]); value=p
  if op in ('contract','guest','observe-boot'):
   stage='runtime_contract'
   value,_=contract(sys.argv[5],p)
   for name in ('python','node','signer'):
    stage={'python':'executable_python','node':'executable_node','signer':'executable_signer'}[name]
    verify_binary(value[name],value[name+'_digest'])
   stage='plan_build'
   if op=='guest':
    from deployment.local_runtime_boundary import verify_vm,Approval
    stage='guest'
    verify_vm(p,Approval(**value['approval']))
   stage='plan_build'
   if op=='observe-boot':
    from deployment.local_runtime_boundary import verify_vm,Approval
    fresh=dict(value['approval']); fresh['boot_id']=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    stage='boot'
    verify_vm(p,Approval(**fresh)); value=fresh
 stage='output'
 print(json.dumps(value,sort_keys=True,separators=(',',':')))
except BaseException as error:
 code=getattr(error,'code',None)
 codes={'ASSET_BOUNDARY', 'ENVIRONMENT', 'OWNERSHIP', 'LIFECYCLE', 'CONFIG', 'APPROVAL_REQUIRED', 'IDENTITY', 'ROLE', 'SOURCE'}
 code=code if type(code) is str and code in codes else 'UNKNOWN'
 print('EVOTE_PROBE_DIAGNOSTIC '+json.dumps({'check':stage,'code':code}),file=sys.stderr)
 raise SystemExit(1)
"""


def probe(release, python, operation, plan=None, runtime=None, identifiers=None):
    # Verify bytes BEFORE executing the selected release. No private payload is
    # ever sent to a release subprocess. Old plan is validated by OLD source.
    with diagnostic_check('probe_guard_1'):
        require(identity(release['root'],release['revision']) == release, 'SOURCE')
    bootstrap=Path(__file__).resolve().parents[1]/'scripts/local_demo_transition.py'
    args=[str(python),'-I','-B','-c',PROBE,str(bootstrap),release['root'],operation]
    if plan is not None: args.append(str(plan))
    if runtime is not None: args.append(str(runtime))
    result=subprocess.run(args,input=None if identifiers is None else canonical(identifiers),
        capture_output=True,timeout=30,cwd=release['root'],
        env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8'})
    try:
        with diagnostic_check('probe_guard_2'):
            require(result.returncode == 0 and len(result.stdout) <= LIMIT, 'SOURCE')
    except ReviewRefused as error:
        try:
            prefix=b'EVOTE_PROBE_DIAGNOSTIC '
            if len(result.stderr)<=4096 and result.stderr.startswith(prefix):
                frame=strict_json(result.stderr[len(prefix):])
                if type(frame) is dict and set(frame)=={'check','code'}:
                    error.probe_check=frame['check'] if type(frame['check']) is str and frame['check'] in PROBE_CHECKS else 'unknown'
                    error.probe_code=frame['code'] if type(frame['code']) is str and frame['code'] in CODES else 'UNKNOWN'
        except Exception: pass  # Invalid diagnostics must never replace the security refusal.
        raise
    value=strict_json(result.stdout)
    with diagnostic_check('probe_guard_3'):
        require(identity(release['root'],release['revision']) == release, 'SOURCE')
    return value


def guest_check(release,python,plan_path,runtime_path):
    # Guest approval also validates the plan: it MUST run under that generation's
    # source, never the bridge's current validator against a historical plan.
    with diagnostic_check('guest_check_probe_1'):
        return probe(release,python,'guest',plan_path,runtime_path)


def observe_boot(release,python,plan_path,runtime_path):
    with diagnostic_check('observe_boot_probe_1'):
        return probe(release,python,'observe-boot',plan_path,runtime_path)


def source_only(old,new):
    with diagnostic_check('source_only_guard_1'):
        require(type(old) is dict and type(new) is dict and set(old) == set(new), 'CONFIG')
    with diagnostic_check('source_only_guard_2'):
        require(old.get('source_digest') != new.get('source_digest'), 'SOURCE')
    with diagnostic_check('source_only_guard_3'):
        require(HEX.fullmatch(new['source_digest']) is not None, 'SOURCE')
    with diagnostic_check('source_only_guard_4'):
        require(canonical({k:v for k,v in old.items() if k != 'source_digest'}) ==
            canonical({k:v for k,v in new.items() if k != 'source_digest'}), 'IDENTITY')


def contract_only(old,new,custody,new_digest):
    expected=json.loads(canonical(old)); expected['custody_directory']=str(custody)
    expected['approval']['plan_digest']=new_digest
    with diagnostic_check('contract_only_guard_1'):
        require(canonical(new) == canonical(expected), 'IDENTITY')


def boot_only(old,new,custody,new_boot):
    with diagnostic_check('boot_only_guard_1'):
        require(type(new_boot) is str and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',new_boot), 'IDENTITY')
    with diagnostic_check('boot_only_guard_2'):
        require(old['approval']['boot_id'] != new_boot,'IDENTITY')
    expected=json.loads(canonical(old)); expected['custody_directory']=str(custody)
    expected['approval']['boot_id']=new_boot
    with diagnostic_check('boot_only_guard_3'):
        require(canonical(new) == canonical(expected),'IDENTITY')


def public_exports(registry,payload,plan):
    public=Custody.public_inventory(payload); ids=key_ids(plan)
    trust=dict(authority=public['manifest_signing']['pin'],evidence=public['evidence_signing']['pin'],
        evidence_key_id=ids['evidence'],publication=public['publication_signing']['pin'],publication_key_id=ids['publication'])
    with diagnostic_check('public_exports_guard_1'):
        require(strict_json(private_read(Path(registry)/'public-trust.json')) == trust,'IDENTITY')
    with diagnostic_check('public_exports_guard_2'):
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
            with diagnostic_check('quiescence_listener'):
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
        with diagnostic_check('quiescence_live_service_uid'):
            require(uid not in service_uids,'LIFECYCLE')
        with diagnostic_check('quiescence_runtime_command'):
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
        with diagnostic_check('write_guard_1'):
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
        with diagnostic_check('new_guard_1'):
            require(type(name) is str and re.fullmatch('[0-9a-f]{32}',name),'CONFIG')
        os.mkdir(name,0o700,dir_fd=self.fd); os.fsync(self.fd)
        return name,self.root/name

    def path(self,name):
        self.ensure_root()
        with diagnostic_check('path_guard_1'):
            require(type(name) is str and re.fullmatch('[0-9a-f]{32}',name) is not None,'CONFIG')
        path=self.root/name; fd=directory(path,private=True); os.close(fd)
        return path

    def active(self):
        value=strict_json(private_read(self.root/'active.json',4096))
        with diagnostic_check('active_guard_1'):
            require(set(value) == {'generation','descriptor'}, 'CONFIG')
        with diagnostic_check('active_check_1'):
            descriptor=self.check(value['generation'])
        with diagnostic_check('active_guard_2'):
            require(digest(read(self.path(value['generation'])/'ready.json')) == value['descriptor'], 'IDENTITY')
        return value['generation'],descriptor

    def check(self,name,_seen=()):
        with diagnostic_check('check_guard_1'):
            require(name not in _seen and len(_seen) < 32,'LIFECYCLE')
        seen=(*_seen,name)
        path=self.path(name); descriptor=strict_json(private_read(path/'ready.json'))
        with diagnostic_check('check_guard_2'):
            require(set(descriptor) == {'release','plan_digest','profile','files','parent','authorization','derived_from','boot'}, 'CONFIG')
        with diagnostic_check('check_guard_3'):
            require(set(descriptor['files']) == {'evote-local-demo-plan.json','evote-local-runtime.json',
                'original-runtime.json','original-plan.json','base-runtime.json','custody.enc'}, 'CONFIG')
        plan=plan_json(private_read(path/'evote-local-demo-plan.json'))
        leaf='evote-local-'+plan['identifiers']['profile'].replace('-','')
        for relative,expected in descriptor['files'].items():
            file=path/leaf/'custody.enc' if relative == 'custody.enc' else path/relative
            with diagnostic_check('check_guard_7'):
                require(digest(private_read(file)) == expected, 'IDENTITY')
        with diagnostic_check('check_guard_4'):
            require(fingerprint(plan) == descriptor['plan_digest'] and plan['identifiers']['profile'] == descriptor['profile'], 'IDENTITY')
        runtime=strict_json(private_read(path/'evote-local-runtime.json'))
        original=strict_json(private_read(path/'original-runtime.json'))
        base=strict_json(private_read(path/'base-runtime.json'))
        if descriptor['derived_from'] is not None:
            with diagnostic_check('check_check_1'):
                origin=self.check(descriptor['derived_from'],seen)
            boot=descriptor['boot']; require(type(boot) is dict and set(boot) == {'old_boot','new_boot','generation'},'CONFIG')
            with diagnostic_check('check_guard_8'):
                require(boot['generation'] == descriptor['derived_from'] and base['approval']['boot_id'] == boot['old_boot'],'IDENTITY')
            with diagnostic_check('check_boot_only_2'):
                boot_only(base,runtime,path/leaf,boot['new_boot'])
            with diagnostic_check('check_guard_9'):
                require(descriptor['parent'] == origin['parent'] and canonical(descriptor['release']) == canonical(origin['release']),'IDENTITY')
            for key in ('original-runtime.json','original-plan.json','evote-local-demo-plan.json','custody.enc'):
                with diagnostic_check('check_guard_13'):
                    require(descriptor['files'][key] == origin['files'][key],'IDENTITY')
            with diagnostic_check('check_guard_10'):
                require(descriptor['files']['base-runtime.json'] == origin['files']['evote-local-runtime.json'],'IDENTITY')
            auth=descriptor['authorization']
            with diagnostic_check('check_guard_11'):
                require(auth['action'] == 'REAPPROVE_BOOT' and auth['old_generation'] == descriptor['derived_from']
                    and auth['new_generation'] == name and auth['old_boot'] == boot['old_boot'] and auth['new_boot'] == boot['new_boot']
                    and auth['contract'] == digest(canonical(runtime)) and auth['guest'] == runtime['approval']
                    and auth['old_plan'] == descriptor['plan_digest'] == auth['new_plan'],'APPROVAL_REQUIRED')
        else:
            with diagnostic_check('check_guard_12'):
                require(descriptor['boot'] is None,'CONFIG')
            with diagnostic_check('check_contract_only_3'):
                contract_only(base,runtime,path/leaf,descriptor['plan_digest'])
            if descriptor['parent'] is None:
                with diagnostic_check('check_guard_14'):
                    require(descriptor['files']['base-runtime.json'] == descriptor['files']['original-runtime.json']
                        and descriptor['files']['original-plan.json'] == descriptor['files']['evote-local-demo-plan.json']
                        and descriptor['authorization']['action'] in {'ENROLL','ENROLL_STALE'},'IDENTITY')
            else:
                with diagnostic_check('check_check_4'):
                    parent=self.check(descriptor['parent'],seen)
                with diagnostic_check('check_guard_15'):
                    require(descriptor['files']['base-runtime.json'] == parent['files']['evote-local-runtime.json'],'IDENTITY')
                for key in ('original-runtime.json','original-plan.json'):
                    with diagnostic_check('check_guard_16'):
                        require(descriptor['files'][key] == parent['files'][key],'IDENTITY')
                old=plan_json(private_read(self.path(descriptor['parent'])/'evote-local-demo-plan.json'))
                with diagnostic_check('check_source_only_5'):
                    source_only(old,plan); release_changes(parent['release'],descriptor['release'])
        with diagnostic_check('check_guard_5'):
            require(runtime['custody_directory'] == str(path/leaf) and runtime['registry_directory'] == str(self.registry), 'IDENTITY')
        with diagnostic_check('check_guard_6'):
            require(runtime['approval']['plan_digest'] == descriptor['plan_digest'], 'IDENTITY')
        return descriptor

    def request(self,action,old,new,release,contract):
        return dict(action=action,old_plan=fingerprint(old),new_plan=fingerprint(new),
            profile=old['identifiers']['profile'],release=digest(canonical(release)),
            contract=digest(canonical(contract)),guest=contract['approval'])

    def describe(self,action,python,*,release=None,plan_path=None,runtime_path=None,name=None,host_review=None):
        """Same checks and request structure as mutation; contains public data only."""
        if action in {'ENROLL','ENROLL_STALE'}:
            with diagnostic_check('describe_probe_3'):
                plan=probe(release,python,'validate',plan_path)
            with diagnostic_check('describe_probe_4'):
                runtime=probe(release,python,'contract',plan_path,runtime_path)
            request=self.request(action,plan,plan,release,runtime)
            if action == 'ENROLL_STALE':
                with diagnostic_check('describe_guard_1'):
                    require(host_review == runtime['approval']['host_review'],'APPROVAL_REQUIRED')
                with diagnostic_check('describe_current_boot_6'):
                    request['observed_guest']=self.current_boot(release,python,plan_path,runtime_path,runtime)
                with diagnostic_check('describe_guard_2'):
                    require(request['observed_guest']['boot_id'] != runtime['approval']['boot_id'],'IDENTITY')
                request['current_host_review']=host_review
            return request
        with diagnostic_check('describe_active_1'):
            active,old_descriptor=self.active(); _,old,runtime=self.verify(active,python)
        if action == 'PREPARE':
            release_changes(old_descriptor['release'],release)
            with diagnostic_check('describe_probe_5'):
                new=probe(release,python,'build',identifiers=old['identifiers']); source_only(old,new)
            return self.request(action,old,new,dict(old=old_descriptor['release'],new=release),runtime)
        with diagnostic_check('describe_verify_2'):
            target,new,runtime=self.verify(name,python)
        value=self.request(action,old,new,dict(old=old_descriptor['release'],new=target['release']),runtime)
        value.update(old_generation=active,new_generation=name,
            old_contract=digest(private_read(self.path(active)/'evote-local-runtime.json')),
            descriptor=digest(private_read(self.path(name)/'ready.json')))
        return value

    def authorize(self,request,confirmation):
        with diagnostic_check('authorize_guard_1'):
            require(confirmation == request['action']+' '+digest(canonical(request)), 'APPROVAL_REQUIRED')

    def stage(self,release,plan_raw,runtime_raw,blob,*,parent,authorization,original_plan=None,
              original_runtime=None,derived_from=None,boot=None,name=None):
        with diagnostic_check('stage_guard_1'):
            require(not self.root.is_relative_to(Path(release['root'])), 'OWNERSHIP')
        name,path=self.new(name); plan=plan_json(plan_raw); base=strict_json(runtime_raw)
        leaf=path/('evote-local-'+plan['identifiers']['profile'].replace('-',''))
        os.mkdir(leaf,0o700); fd=directory(path,private=True); os.fsync(fd); os.close(fd)
        runtime=json.loads(canonical(base)); runtime['custody_directory']=str(leaf)
        runtime['approval']['plan_digest']=fingerprint(plan)
        if boot is not None: runtime['approval']['boot_id']=boot['new_boot']
        with diagnostic_check('stage_guard_2'):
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
        with diagnostic_check('stage_check_1'):
            self.check(name)
        return name

    def select(self,name):
        self.ensure_root()
        with diagnostic_check('select_check_1'):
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
        with diagnostic_check('verify_check_1'):
            descriptor=self.check(name); path=self.path(name)
        with diagnostic_check('verify_guard_1'):
            require(not self.root.is_relative_to(Path(descriptor['release']['root'])), 'OWNERSHIP')
        with diagnostic_check('verify_probe_2'):
            plan=probe(descriptor['release'],python,'validate',path/'evote-local-demo-plan.json')
        with diagnostic_check('verify_probe_3'):
            runtime=probe(descriptor['release'],python,'contract',path/'evote-local-demo-plan.json',path/'evote-local-runtime.json')
        with diagnostic_check('verify_guard_2'):
            require(runtime['registry_directory'] == str(self.registry) and runtime['python'] == str(python), 'IDENTITY')
        if live: guest_check(descriptor['release'],python,path/'evote-local-demo-plan.json',path/'evote-local-runtime.json')
        return descriptor,plan,runtime

    def enroll(self,release,plan_path,runtime_path,python,password,confirmation,*,stale=False,host_review=None):
        with diagnostic_check('enroll_guard_1'):
            require(not (self.root/'active.json').exists() and not (self.root/'active.json').is_symlink(), 'LIFECYCLE')
        with diagnostic_check('enroll_guard_2'):
            require(not any(self.root.iterdir()),'LIFECYCLE')
        with diagnostic_check('enroll_probe_1'):
            plan=probe(release,python,'validate',plan_path)
        with diagnostic_check('enroll_probe_2'):
            runtime=probe(release,python,'contract',plan_path,runtime_path)
        with diagnostic_check('enroll_guard_3'):
            require(runtime['python'] == str(python),'IDENTITY')
        if stale:
            with diagnostic_check('enroll_current_boot_10'):
                observed=self.current_boot(release,python,plan_path,runtime_path,runtime)
            with diagnostic_check('enroll_guard_6'):
                require(observed['boot_id'] != runtime['approval']['boot_id'],'IDENTITY')
        else: guest_check(release,python,plan_path,runtime_path)
        with diagnostic_check('enroll_quiescent_3'):
            quiescent(runtime)
        custody=Path(runtime['custody_directory'])
        with diagnostic_check('enroll_guard_4'):
            require(custody.name == 'evote-local-'+plan['identifiers']['profile'].replace('-','')
                and not custody.is_relative_to(Path(release['root'])), 'OWNERSHIP')
        request=self.request('ENROLL_STALE' if stale else 'ENROLL',plan,plan,release,runtime)
        if stale:
            with diagnostic_check('enroll_guard_7'):
                require(host_review == runtime['approval']['host_review'],'APPROVAL_REQUIRED')
            request['observed_guest']=observed; request['current_host_review']=host_review
        with diagnostic_check('enroll_authorize_4'):
            self.authorize(request,confirmation)
        blob=private_read(Path(runtime['custody_directory'])/'custody.enc')
        with diagnostic_check('enroll_unseal_5'):
            payload=unseal(plan,blob,password)
        with diagnostic_check('enroll_validate_materials_6'):
            validate_materials(payload)
        with diagnostic_check('enroll_public_exports_7'):
            public_exports(self.registry,payload,plan)
        with diagnostic_check('enroll_guard_5'):
            require(plan_json(read(plan_path,32768)) == plan and strict_json(read(runtime_path,32768)) == runtime,'IDENTITY')
        with diagnostic_check('enroll_stage_8'):
            name=self.stage(release,read(plan_path,32768),read(runtime_path,32768),blob,parent=None,authorization=request)
        with diagnostic_check('enroll_verify_9'):
            self.verify(name,python,live=not stale)
        if stale:
            self.write(self.root/'pending-enrollment.json',canonical(dict(generation=name,descriptor=digest(read(self.path(name)/'ready.json')))))
            with diagnostic_check('enroll_audit_11'):
                self.audit('STALE_ENROLLED',name,request)
        else: self.select(name); self.audit('ENROLLED',name,request)
        return name

    def prepare(self,release,python,password,confirmation):
        with diagnostic_check('prepare_active_1'):
            active,_=self.active(); _,old,runtime=self.verify(active,python); quiescent(runtime)
        release_changes(self.check(active)['release'],release)
        with diagnostic_check('prepare_probe_2'):
            new=probe(release,python,'build',identifiers=old['identifiers']); source_only(old,new)
        request=self.request('PREPARE',old,new,dict(old=self.check(active)['release'],new=release),runtime)
        with diagnostic_check('prepare_authorize_3'):
            self.authorize(request,confirmation)
        old_blob=private_read(Path(runtime['custody_directory'])/'custody.enc')
        with diagnostic_check('prepare_unseal_4'):
            payload=unseal(old,old_blob,password)
        with diagnostic_check('prepare_validate_materials_5'):
            validate_materials(payload)
        with diagnostic_check('prepare_public_exports_6'):
            public_exports(self.registry,payload,old)
        with diagnostic_check('prepare_seal_7'):
            blob=seal(new,payload,password)
        with diagnostic_check('prepare_unseal_8'):
            recovered=unseal(new,blob,password)
        with diagnostic_check('prepare_validate_materials_9'):
            validate_materials(recovered)
        with diagnostic_check('prepare_guard_1'):
            require(canonical(payload) == canonical(recovered),'IDENTITY')
        with diagnostic_check('prepare_guard_2'):
            require(Custody.public_inventory(payload) == Custody.public_inventory(recovered)
                and key_ids(old) == key_ids(new), 'IDENTITY')
        with diagnostic_check('prepare_stage_10'):
            name=self.stage(release,canonical(new),read(self.path(active)/'evote-local-runtime.json'),blob,
                parent=active,authorization=request,original_plan=private_read(self.path(active)/'original-plan.json'),
                original_runtime=private_read(self.path(active)/'original-runtime.json'))
        with diagnostic_check('prepare_verify_11'):
            self.verify(name,python)
        with diagnostic_check('prepare_audit_12'):
            self.audit('PREPARED',name,request)
        return name

    def boot_origin(self,name):
        for _ in range(32):
            with diagnostic_check('boot_origin_check_1'):
                descriptor=self.check(name)
            if descriptor['derived_from'] is None: return name
            name=descriptor['derived_from']
        require(False,'LIFECYCLE')

    def rollback_target(self,active,target):
        parent=self.check(active)['parent']
        return parent is not None and self.boot_origin(parent) == self.boot_origin(target)

    def current_boot(self,release,python,plan_path,runtime_path,runtime):
        with diagnostic_check('current_boot_observe_boot_1'):
            observed=observe_boot(release,python,plan_path,runtime_path)
        require(type(observed) is dict and set(observed) == set(runtime['approval']),'IDENTITY')
        expected=dict(runtime['approval']); expected['boot_id']=observed['boot_id']
        require(canonical(observed) == canonical(expected),'IDENTITY')
        return observed

    def boot_request(self,python,*,target=None,new_generation=None,host_review=None):
        selector=self.root/'active.json'
        if selector.exists() or selector.is_symlink():
            with diagnostic_check('boot_request_active_6'):
                active,active_descriptor=self.active(); initial=False
        else:
            # Missing/corrupt ordinary selectors never become a boot-selection
            # override. Only explicit, never-selected stale enrollment can seed.
            with diagnostic_check('boot_request_guard_5'):
                require(target is not None and not (self.root/'enrollment-locked.json').exists()
                    and not (self.root/'enrollment-locked.json').is_symlink(),'LIFECYCLE')
            pending=strict_json(private_read(self.root/'pending-enrollment.json',4096))
            with diagnostic_check('boot_request_guard_6'):
                require(set(pending) == {'generation','descriptor'} and pending['generation'] == target,'IDENTITY')
            active=target; active_descriptor=self.check(active); initial=True
            with diagnostic_check('boot_request_guard_7'):
                require(active_descriptor['authorization']['action'] == 'ENROLL_STALE'
                    and active_descriptor['parent'] is None and active_descriptor['derived_from'] is None
                    and pending['descriptor'] == digest(read(self.path(active)/'ready.json')),'IDENTITY')
        target=active if target is None else target
        with diagnostic_check('boot_request_guard_1'):
            require(target == active or self.rollback_target(active,target),'LIFECYCLE')
        # Deliberately structural only until a fresh contract exists; normal
        # verify/launch/prepare/recover/switch still require live approval.
        target_runtime=strict_json(private_read(self.path(target)/'evote-local-runtime.json'))
        with diagnostic_check('boot_request_quiescent_1'):
            quiescent(target_runtime)
        if target != active: self.verify(active,python,live=False)
        with diagnostic_check('boot_request_verify_2'):
            descriptor,plan,runtime=self.verify(target,python,live=False)
        with diagnostic_check('boot_request_quiescent_3'):
            quiescent(runtime)
        with diagnostic_check('boot_request_guard_2'):
            require(host_review == runtime['approval']['host_review'],'APPROVAL_REQUIRED')
        path=self.path(target)
        with diagnostic_check('boot_request_current_boot_4'):
            observed=self.current_boot(descriptor['release'],python,path/'evote-local-demo-plan.json',path/'evote-local-runtime.json',runtime)
        name=uuid4().hex if new_generation is None else new_generation
        with diagnostic_check('boot_request_guard_3'):
            require(type(name) is str and re.fullmatch('[0-9a-f]{32}',name),'CONFIG')
        with diagnostic_check('boot_request_guard_4'):
            require(not (self.root/name).exists() and not (self.root/name).is_symlink(),'LIFECYCLE')
        candidate=json.loads(canonical(runtime)); candidate['approval']=observed
        candidate['custody_directory']=str(self.root/name/('evote-local-'+plan['identifiers']['profile'].replace('-','')))
        with diagnostic_check('boot_request_boot_only_5'):
            boot_only(runtime,candidate,Path(candidate['custody_directory']),observed['boot_id'])
        request=self.request('REAPPROVE_BOOT',plan,plan,descriptor['release'],candidate)
        request.update(old_generation=target,new_generation=name,active_generation=active,
            active_descriptor=digest(read(self.path(active)/'ready.json')),old_contract=digest(canonical(runtime)),
            old_boot=runtime['approval']['boot_id'],new_boot=observed['boot_id'],current_host_review=host_review,initial=initial)
        return request

    def reapprove_boot(self,python,request,confirmation):
        with diagnostic_check('reapprove_boot_boot_request_1'):
            expected=self.boot_request(python,target=request['old_generation'],new_generation=request['new_generation'],
                host_review=request['current_host_review'])
        with diagnostic_check('reapprove_boot_guard_1'):
            require(canonical(request) == canonical(expected),'APPROVAL_REQUIRED')
        with diagnostic_check('reapprove_boot_authorize_2'):
            self.authorize(expected,confirmation)
        target=request['old_generation']; path=self.path(target)
        with diagnostic_check('reapprove_boot_verify_3'):
            descriptor,plan,runtime=self.verify(target,python,live=False)
        # No decryption, seal, key generation or passphrase is involved. Exact
        # plan/ciphertext bytes are copied and checked against the source record.
        with diagnostic_check('reapprove_boot_stage_4'):
            name=self.stage(descriptor['release'],private_read(path/'evote-local-demo-plan.json'),
                private_read(path/'evote-local-runtime.json'),private_read(Path(runtime['custody_directory'])/'custody.enc'),
                parent=descriptor['parent'],authorization=request,original_plan=private_read(path/'original-plan.json'),
                original_runtime=private_read(path/'original-runtime.json'),derived_from=target,
                boot=dict(old_boot=request['old_boot'],new_boot=request['new_boot'],generation=target),name=request['new_generation'])
        with diagnostic_check('reapprove_boot_verify_5'):
            self.verify(name,python)  # Full selected-release live validation, no exception.
        if target == request['active_generation']:
            if request['initial']:
                self.write(self.root/'enrollment-locked.json',canonical(dict(generation=name)))
            with diagnostic_check('reapprove_boot_select_6'):
                self.select(name); self.audit('BOOT_REAPPROVED',name,request)
        else:
            with diagnostic_check('reapprove_boot_audit_7'):
                self.audit('BOOT_TARGET_PREPARED',name,request)  # Rollback needs separate authorization.
        return name

    def switch(self,name,python,password,confirmation,*,rollback=False):
        with diagnostic_check('switch_active_1'):
            active,_=self.active(); _,old,_=self.verify(active,python)
        with diagnostic_check('switch_verify_2'):
            descriptor,new,runtime=self.verify(name,python); quiescent(runtime)
        if rollback:
            with diagnostic_check('switch_guard_3'):
                require(self.rollback_target(active,name),'LIFECYCLE')
            with diagnostic_check('switch_source_only_11'):
                source_only(new,old)
            release_changes(descriptor['release'],self.check(active)['release'])
        else:
            with diagnostic_check('switch_guard_4'):
                require(descriptor['parent'] == active,'LIFECYCLE'); source_only(old,new)
            release_changes(self.check(active)['release'],descriptor['release'])
        with diagnostic_check('switch_guard_1'):
            require(private_read(self.path(active)/'original-runtime.json') == private_read(self.path(name)/'original-runtime.json'), 'IDENTITY')
        request=self.request('ROLLBACK' if rollback else 'ACTIVATE',old,new,
            dict(old=self.check(active)['release'],new=descriptor['release']),runtime)
        request.update(old_generation=active,new_generation=name,
            old_contract=digest(private_read(self.path(active)/'evote-local-runtime.json')),
            descriptor=digest(private_read(self.path(name)/'ready.json')))
        with diagnostic_check('switch_authorize_3'):
            self.authorize(request,confirmation)
        with diagnostic_check('switch_verify_4'):
            _,_,old_runtime=self.verify(active,python)
        with diagnostic_check('switch_unseal_5'):
            left=unseal(old,private_read(Path(old_runtime['custody_directory'])/'custody.enc'),password)
        with diagnostic_check('switch_unseal_6'):
            right=unseal(new,private_read(Path(runtime['custody_directory'])/'custody.enc'),password)
        with diagnostic_check('switch_validate_materials_7'):
            validate_materials(left)
        with diagnostic_check('switch_validate_materials_8'):
            validate_materials(right)
        with diagnostic_check('switch_guard_2'):
            require(canonical(left) == canonical(right),'IDENTITY')
        with diagnostic_check('switch_public_exports_9'):
            public_exports(self.registry,right,new)
        # No SQL or election-state mutation. Deployment compatibility approval
        # covers same migrations/protocols; unknown source changes are not allowed.
        with diagnostic_check('switch_select_10'):
            self.select(name); self.audit('ROLLED_BACK' if rollback else 'ACTIVATED',name,request)

    def recover(self,python):
        with diagnostic_check('recover_active_1'):
            name,_=self.active(); _,_,runtime=self.verify(name,python); quiescent(runtime)
        with diagnostic_check('recover_audit_2'):
            self.audit('RECONCILED',name)
        return name

    def launch(self,python,gate_fd):
        # Caller holds generation gate, NOT controller.lock: historical child
        # acquires that same existing lock itself. Gate held until child exits.
        with diagnostic_check('launch_active_1'):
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
