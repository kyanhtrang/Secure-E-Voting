"""Bounded source, boot and Voting-UID generations. No SQL/NSS/material creation.

Docker evidence is read-only; fixed lifecycle actions delegate to the selected
unchanged controller. The operator, never this coordinator, changes the UID.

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
import time
import struct
import errno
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
    '.github/workflows/guarded-local-runtime.yml','scripts/guarded_local_runtime_ci.py'}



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
REFUSAL_CHECKS = REFUSAL_CHECKS | frozenset(('systemd_namespace_01', 'systemd_namespace_02', 'systemd_namespace_03', 'systemd_namespace_04', 'systemd_namespace_05', 'systemd_namespace_06', 'systemd_namespace_07', 'systemd_namespace_08', 'systemd_namespace_09', 'systemd_namespace_10', 'systemd_namespace_11', 'systemd_namespace_12', 'systemd_namespace_13', 'systemd_namespace_14', 'systemd_namespace_15', 'systemd_namespace_16', 'systemd_namespace_17', 'systemd_namespace_18', 'systemd_namespace_19', 'systemd_namespace_20', 'systemd_namespace_21', 'systemd_namespace_22', 'systemd_namespace_23', 'systemd_namespace_24', 'systemd_namespace_25', 'systemd_namespace_26', 'systemd_namespace_27', 'systemd_manager_01', 'systemd_manager_02', 'systemd_manager_03', 'systemd_manager_04', 'systemd_manager_05', 'systemd_manager_06', 'systemd_manager_07', 'systemd_manager_08', 'systemd_manager_09', 'systemd_manager_10', 'systemd_manager_11', 'systemd_manager_12', 'systemd_manager_13', 'systemd_manager_14', 'systemd_manager_15', 'systemd_manager_16', 'systemd_manager_17', 'systemd_manager_18', 'systemd_link_01', 'systemd_link_02', 'systemd_link_03', 'systemd_link_04', 'systemd_link_05', 'systemd_link_06', 'systemd_link_07', 'systemd_link_08', 'systemd_link_09', 'systemd_link_10'))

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


# Identity remediation is separate from source/boot derivation. No mutation of
# NSS, filesystem owners, container configuration or database contents is here.
IDENTITY_REVIEW = 'REVIEWED dedicated Ubuntu host; complete mount/resource inventory; no unmanaged Voting resources'
IDENTITY_PHASES = ('identity-intent.json','identity-host.json','identity-audit.json','identity-complete.json')
MAX_PROCESSES = 4096
MAX_FS_ENTRIES = 1000000


def identity_only(old,new,custody,old_uid,new_uid,gid):
    require(type(old_uid) is int and type(new_uid) is int and type(gid) is int
        and 0 < new_uid < 2**32-1 and old_uid > 0 and gid > 0 and old_uid != new_uid,'IDENTITY')
    require(old['accounts']['voting'] == [old_uid,gid],'IDENTITY')
    expected=json.loads(canonical(old)); expected['custody_directory']=str(custody)
    expected['accounts']['voting']=[new_uid,gid]
    require(canonical(new)==canonical(expected),'IDENTITY')


def bounded_bytes(path,limit=16384):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd); raw=os.read(fd,limit+1); after=os.fstat(fd)
        require(len(raw)<=limit and (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
            == (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'IDENTITY')
        return raw
    finally: os.close(fd)


def process_identity(pid):
    path=Path('/proc')/str(pid)
    def start():return int(bounded_bytes(path/'stat').decode().rsplit(')',1)[1].split()[19])
    def status():
        lines=bounded_bytes(path/'status').decode().splitlines()
        def ids(name,count=None):
            values=[int(n) for n in next(v for v in lines if v.startswith(name+':')).split()[1:]]
            require((count is None or len(values)==count) and all(0<=n<2**32 for n in values),'IDENTITY')
            return values
        return dict(uids=ids('Uid',4),gids=ids('Gid',4),groups=ids('Groups'))
    before=start(); value=status()
    maps=[bounded_bytes(path/n,4096).decode('ascii') for n in ('uid_map','gid_map')]
    ns=[(path/'ns'/n).stat().st_ino for n in ('pid','user')]
    require(before==start() and value==status() and maps==[bounded_bytes(path/n,4096).decode('ascii') for n in ('uid_map','gid_map')]
        and ns==[(path/'ns'/n).stat().st_ino for n in ('pid','user')],'IDENTITY')
    return dict(start=before,**value,maps=maps,namespaces=ns)


def map_identity(raw,number):
    require(type(raw) is str and type(number) is int and number>=0,'IDENTITY')
    rows=[tuple(int(n) for n in line.split()) for line in raw.splitlines()]
    require(0<len(rows)<=32 and all(len(r)==3 and min(r)>=0 and r[2]>0 and max(r[0]+r[2],r[1]+r[2])<=2**32 for r in rows),'IDENTITY')
    for column in (0,1):
        ordered=sorted((r[column],r[column]+r[2]) for r in rows)
        require(all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])),'IDENTITY')
    hits=[outside+number-inside for inside,outside,count in rows if inside<=number<inside+count]
    require(len(hits)==1,'IDENTITY'); return hits[0]


def identity_accounts(runtime):
    import pwd,grp
    require(Path('/proc/self/ns/user').stat().st_ino==Path('/proc/1/ns/user').stat().st_ino,'OWNERSHIP')
    values={}; groups=grp.getgrall(); entries=pwd.getpwall()
    require(len({p.pw_uid for p in entries})==len(entries) and len({p.pw_name for p in entries})==len(entries),'IDENTITY')
    for kind,pair in list(runtime['accounts'].items())+[('relay_'+k,v) for k,v in runtime['relay_accounts'].items()]:
        entry=pwd.getpwnam('evote_'+kind)
        require([entry.pw_uid,entry.pw_gid]==pair and entry.pw_dir=='/nonexistent'
            and entry.pw_shell in {'/usr/sbin/nologin','/bin/false'},'OWNERSHIP')
        require(grp.getgrgid(entry.pw_gid).gr_name not in {'docker','sudo','adm'},'OWNERSHIP')
        memberships=sorted(g.gr_gid for g in groups if entry.pw_name in g.gr_mem and g.gr_gid!=entry.pw_gid)
        require(not memberships,'OWNERSHIP')
        values[kind]=[entry.pw_uid,entry.pw_gid,entry.pw_dir,entry.pw_shell,memberships]
    return values,entries,groups


def database_identity(boundary,*,live):
    require(type(boundary) is dict and set(boundary)=={'containers','daemon','docker_root'},'IDENTITY')
    require(set(boundary['containers'])=={'ra','voting'},'IDENTITY')
    future_uids=set(); future_gids=set(); domains=[]
    for value in boundary['containers'].values():
        require(type(value) is dict and set(value)=={'id','pid','running','userns','volume','image_paths','started','network','volume_identity','image_id'},'IDENTITY')
        require(value['running'] is live,'LIFECYCLE')
        domains.append(value['volume']); domains.extend(value['image_paths'])
        if live:
            sample=process_identity(value['pid']); um,gm=sample['maps']
            require(set(sample['uids'])=={map_identity(um,999)} and set(sample['gids'])=={map_identity(gm,999)},'IDENTITY')
            future_uids.update(sample['uids']); future_gids.update(sample['gids']+sample['groups'])
        else:
            # Stopped userns-remapped containers cannot supply a live map. No
            # persisted snapshot/volume owner is substituted for that evidence.
            daemon=boundary['daemon']
            require(value['userns'] in {'','host'} and not any('userns' in n or 'rootless' in n for n in daemon),'IDENTITY')
            import socket
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as channel:
                channel.connect('/var/run/docker.sock')
                pid,uid,_=struct.unpack('3i',channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            sample=process_identity(pid)
            require(uid==0 and set(sample['uids'])=={0} and sample['namespaces'][1]==Path('/proc/1/ns/user').stat().st_ino,'IDENTITY')
            um,gm=sample['maps']
            require(all(map_identity(um,n)==n for n in (0,999)) and all(map_identity(gm,n)==n for n in (0,101,999)),'IDENTITY')
        future_uids.update(map_identity(um,n) for n in (0,999))
        future_gids.update(map_identity(gm,n) for n in (0,101,999))
        if live:require(process_identity(value['pid'])==sample,'IDENTITY')
    return future_uids,future_gids,domains


def runtime_isolation(runtime,boundary,*,live):
    accounts,_,_=identity_accounts(runtime)
    uids,gids,_=database_identity(boundary,live=live)
    require(not uids & {v[0] for v in accounts.values()} and not gids & {v[1] for v in accounts.values()},'OWNERSHIP')
    require(identity_accounts(runtime)[0]==accounts,'IDENTITY')
    return dict(uids=sorted(uids),gids=sorted(gids))



SYSTEMD_ROOTS=tuple('/'+prefix+'/systemd/'+kind+suffix
    for prefix in ('etc','run','usr/local/lib','usr/lib','lib')
    for kind in ('system','user')
    for suffix in ('','.control','.attached'))
SYSTEMD_ROOTS+=('/run/systemd/transient','/run/systemd/generator.early','/run/systemd/generator',
    '/run/systemd/generator.late','/run/systemd/user-generators',
    '/etc/xdg/systemd/user','/run/xdg/systemd/user')
SYSTEMD_UID_PROPERTIES={'User','SocketUser','UID'}


def systemd_uid_value(value,old_uid,new_uid):
    # Do not interpret specifiers, expansion, quoting or continuation as a
    # literal account identity. Unknown resolution is an admission refusal.
    require(value=='' or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*|[0-9]+',value) is not None,'IDENTITY')
    require(value!='evote_voting' and (not value.isdecimal() or int(value) not in {old_uid,new_uid}),'OWNERSHIP')


def systemd_resource(path):
    if any(path.is_relative_to(Path(root)) for root in SYSTEMD_ROOTS):return True
    parts=path.parts
    # XDG user units/drop-ins, including per-user runtime generators.
    return any(parts[i:i+3] in {('.config','systemd','user'),('.local','share','systemd')}
        for i in range(len(parts)-2)) or (
        len(parts)>5 and parts[1:3]==('run','user') and parts[3].isdigit() and parts[4]=='systemd')


def systemd_unit_name(path):
    for part in reversed(path.parts):
        if part.endswith('.d'):return part[:-2]
    return path.name


def systemd_expand(value,unit):
    require(type(unit) is str and '.' in unit,'IDENTITY')
    stem=unit.rsplit('.',1)[0];prefix,mark,instance=stem.partition('@')
    def unescape(text):
        # systemd unit-name escaping: literal '-' represents '/', escaped
        # bytes represent UTF-8. No shell/environment expansion is involved.
        result=bytearray();index=0
        while index<len(text):
            if text[index:index+2]=='\\\\x':
                require(re.fullmatch('[0-9a-fA-F]{2}',text[index+2:index+4]) is not None,'IDENTITY')
                result.append(int(text[index+2:index+4],16));index+=4
            else:
                require(text[index]!='\\\\','IDENTITY')
                result.extend(('/' if text[index]=='-' else text[index]).encode());index+=1
        return result.decode('utf-8',errors='strict')
    values={'%':'%','n':unit,'N':stem,'p':prefix,'P':unescape(prefix)}
    if mark and instance:values.update(i=instance,I=unescape(instance))
    def replace(match):
        key=match.group(1);require(key in values,'IDENTITY');return values[key]
    require(re.search(r'%(?:$|[^%niINpP])',value) is None,'IDENTITY')
    return re.sub(r'%(.)',replace,value)


def systemd_lines(raw):
    """systemd.syntax logical lines; comments inside continuations are ignored."""
    text=raw.decode('utf-8',errors='strict');require('\x00' not in text,'IDENTITY')
    pending=''
    for physical in text.splitlines():
        line=physical.strip()
        if not line or line.startswith(('#',';')):continue
        require(not line.startswith('.include'),'IDENTITY')
        if (len(line)-len(line.rstrip('\\')))%2:
            pending+=line[:-1]+' ';require(len(pending)<=1000000,'IDENTITY');continue
        yield pending+line;pending=''
    require(not pending,'IDENTITY')


def _systemd_require(condition,code,*,identifier):
    """Attach a finite predicate identity without changing refusal semantics."""
    with diagnostic_check(identifier):
        require(condition,code)


def systemd_namespace_evidence(properties,unit,old_uid,new_uid,system_scope):
    """Prove a bounded boolean mapping and its identity/resource envelope.

    Not program-behaviour attestation. Complete filesystem/ACL/procfs admission
    remains mandatory; successful namespace creation is not presumed.
    """
    import pwd,grp,shlex
    _systemd_require(system_scope,'ENVIRONMENT',identifier='systemd_namespace_01')
    def single(key,default=''):
        values=set(properties.get(key,[default]));_systemd_require(len(values)==1,'IDENTITY',identifier='systemd_namespace_02')
        return next(iter(values))
    _systemd_require(single('PrivateUsers').lower() in {'yes','true','on','1'},'ENVIRONMENT',identifier='systemd_namespace_03')
    _systemd_require(single('DynamicUser','no').lower() in {'','no','false','off','0'},'ENVIRONMENT',identifier='systemd_namespace_04')
    for key in ('JoinsNamespaceOf','UserNamespacePath','UIDMap','GIDMap','AmbientCapabilities'):
        _systemd_require(not single(key),'ENVIRONMENT',identifier='systemd_namespace_05')
    _systemd_require(single('PermissionsStartOnly','no').lower() in {'','no','false','off','0'},'ENVIRONMENT',identifier='systemd_namespace_06')
    _systemd_require(single('ProtectSystem')=='strict' and single('ProtectHome').lower()
        in {'yes','true','1','read-only','tmpfs'},'ENVIRONMENT',identifier='systemd_namespace_07')
    user=single('User');user=systemd_expand(user,unit) if '%' in user else user
    _systemd_require(user and '$' not in user,'IDENTITY',identifier='systemd_namespace_08')
    entry=pwd.getpwuid(int(user)) if user.isdecimal() else pwd.getpwnam(user)
    _systemd_require(entry.pw_uid>0 and entry.pw_name!='evote_voting','OWNERSHIP',identifier='systemd_namespace_09')
    group=single('Group');group=systemd_expand(group,unit) if '%' in group else group
    primary=grp.getgrgid(int(group)) if group.isdecimal() else (grp.getgrnam(group) if group else grp.getgrgid(entry.pw_gid))
    nobody=pwd.getpwnam('nobody')
    _systemd_require(int(bounded_bytes('/proc/sys/kernel/overflowuid').strip())==nobody.pw_uid
        and int(bounded_bytes('/proc/sys/kernel/overflowgid').strip())==nobody.pw_gid,'IDENTITY',identifier='systemd_namespace_10')
    mapped={0,entry.pw_uid,nobody.pw_uid}
    _systemd_require(not mapped & {old_uid,new_uid},'OWNERSHIP',identifier='systemd_namespace_11')
    memberships=[g for g in grp.getgrall() if entry.pw_name in g.gr_mem]
    _systemd_require(len(memberships)<=1024,'IDENTITY',identifier='systemd_namespace_12')
    group_records=[primary,*memberships]
    groups={0,primary.gr_gid,nobody.pw_gid,*[g.gr_gid for g in memberships]};resources=[];executables=[]
    for value in properties.get('SupplementaryGroups',[]):
        for name in value.split():
            _systemd_require('%' not in name and '$' not in name,'IDENTITY',identifier='systemd_namespace_13')
            item=grp.getgrgid(int(name)) if name.isdecimal() else grp.getgrnam(name)
            group_records.append(item);groups.add(item.gr_gid)
    _systemd_require(not {'root','sudo','adm','docker','lxd','disk','shadow','systemd-journal'}
        & {g.gr_name for g in group_records},'ENVIRONMENT',identifier='systemd_namespace_14')
    for key in ('ReadWritePaths','ReadOnlyPaths','BindPaths','BindReadOnlyPaths'):
        for value in properties.get(key,[]):
            for item in shlex.split(value):
                _systemd_require('%' not in item and '$' not in item and ':' not in item,'IDENTITY',identifier='systemd_namespace_15')
                path=Path(item.removeprefix('-'))
                _systemd_require(path.is_absolute() and '..' not in path.parts and not path.is_symlink() and path.resolve(strict=True)==path,'OWNERSHIP',identifier='systemd_namespace_16')
                info=path.lstat();_systemd_require(info.st_uid not in {old_uid,new_uid},'OWNERSHIP',identifier='systemd_namespace_17')
                if key in {'ReadWritePaths','BindPaths'}:_systemd_require(info.st_uid in {0,entry.pw_uid},'IDENTITY',identifier='systemd_namespace_18')
                resources.append([str(path),info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode])
    for key,values in properties.items():
        if not key.startswith('Exec'):continue
        for value in values:
            if not value:continue
            argv=shlex.split(value);_systemd_require(argv and argv[0].startswith('/'),'ENVIRONMENT',identifier='systemd_namespace_19')
            _systemd_require(not any(c in value for c in ('$', '%',chr(96))),'ENVIRONMENT',identifier='systemd_namespace_20')
            path=Path(argv[0]);_systemd_require(path.name not in {'sh','bash','dash','env','sudo','su','setpriv','nsenter','unshare'},'ENVIRONMENT',identifier='systemd_namespace_21')
            info=path.lstat()
            _systemd_require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o6022,'OWNERSHIP',identifier='systemd_namespace_22')
            try:cap=os.getxattr(path,'security.capability',follow_symlinks=False)
            except OSError as e:
                _systemd_require(e.errno in {errno.ENODATA,errno.ENOTSUP,errno.EOPNOTSUPP},'OWNERSHIP',identifier='systemd_namespace_23');cap=b''
            _systemd_require(not cap,'ENVIRONMENT',identifier='systemd_namespace_24')
            executables.append([str(path),digest(read(path,64*1024*1024))])
    _systemd_require(executables,'IDENTITY',identifier='systemd_namespace_25')
    version=subprocess.run(['/usr/bin/systemctl','--version'],capture_output=True,timeout=5,
        env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8'})
    _systemd_require(version.returncode==0 and len(version.stdout)<=4096
        and re.match(rb'systemd 255(?:[ .]|$)',version.stdout) is not None,'ENVIRONMENT',identifier='systemd_namespace_26')
    _systemd_require(all(tuple(pwd.getpwnam(item.pw_name))==tuple(item) for item in (entry,nobody))
        and all(tuple(grp.getgrnam(item.gr_name))==tuple(item) for item in group_records)
        and [tuple(g) for g in grp.getgrall() if entry.pw_name in g.gr_mem]==[tuple(g) for g in memberships],'IDENTITY',identifier='systemd_namespace_27')
    return dict(relevance='unrelated',mapping='boolean-minimal',systemd=255,uids=sorted(mapped),
        gids=sorted(groups),resources=resources,executables=executables)


def systemd_unit_text(raw,old_uid,new_uid,unit=None,*,system_scope=False,namespace_properties=None):
    properties={}
    for line in systemd_lines(raw):
        if line.startswith('['):require(line.endswith(']'),'IDENTITY');continue
        require('=' in line,'IDENTITY')
        key,value=line.split('=',1);key=key.strip();value=value.strip()
        properties.setdefault(key,[]).append(value)
        if key in SYSTEMD_UID_PROPERTIES:
            if unit is not None and '@.' in unit and value in {'%i','%I'}:continue
            if '%' in value:value=systemd_expand(value,unit)
            systemd_uid_value(value,old_uid,new_uid)
        if key in {'RootDirectory','RootImage','ExtensionImages','ExtensionDirectories','UserNamespacePath','UIDMap','GIDMap'}:
            require(not value,'ENVIRONMENT')
    require('evote_voting' not in raw.decode(),'OWNERSHIP')
    if any(v.lower() not in {'','no','false','off','0'} for v in properties.get('PrivateUsers',[])):
        return systemd_namespace_evidence(namespace_properties or properties,unit,old_uid,new_uid,system_scope)
    return dict(relevance='no-extra-user-namespace')



def systemd_alias_identity(raw,alias,target):
    if alias==target:return
    for line in systemd_lines(raw):
        if '=' not in line or line.lstrip().startswith(('#',';')):continue
        key,value=line.split('=',1);value=value.strip()
        if key.strip() not in SYSTEMD_UID_PROPERTIES or '%' not in value:continue
        # Instance-only aliases can preserve a concrete template binding.
        # Prefix/full-name dependent aliases need canonical manager resolution;
        # do not guess their identity from an alias pathname.
        require(value in {'%i','%I'} and '@' in alias and '@' in target,'IDENTITY')
        a=alias.rsplit('.',1);b=target.rsplit('.',1)
        require(a[1]==b[1] and b[0].partition('@')[2] in {'',a[0].partition('@')[2]},'IDENTITY')


def systemd_check_units(records,old_uid,new_uid,*,system_units=()):
    """Conservatively inspect every fragment, alias, drop-in and activation edge.

    The manager snapshot separately validates loaded effective identities.
    This union also covers not-yet-loaded instances. Conflicting overridden
    fragments still refuse; arbitrary template expressions are not admitted.
    """
    normalized=[]
    for record in records:
        require(type(record) in {tuple,list} and len(record) in {2,3},'IDENTITY')
        name,raw=record[:2];origin=record[2] if len(record)==3 else name
        require(type(name) is str and type(origin) is str and type(raw) is bytes
            and len(raw)<=1000000,'IDENTITY')
        if origin!=name:
            # Provenance is supplied by the descriptor-safe alias read, not
            # reconstructed from DefaultInstance or from a caller's phase.
            require(re.fullmatch(r'[A-Za-z0-9_@.\\:~-]+',origin) is not None
                and re.fullmatch(r'[A-Za-z0-9_@.\\:~-]+',name) is not None,'IDENTITY')
            require(origin.rsplit('.',1)[-1]==name.rsplit('.',1)[-1],'IDENTITY')
            systemd_alias_identity(raw,name,origin)
        normalized.append((name,raw,origin))
    records=normalized
    units={};queue=[];seen=set();proofs=[];combined={}
    for name,raw,origin in records:
        props=combined.setdefault(name,{})
        for line in systemd_lines(raw):
            if '=' in line and not line.startswith('['):
                key,value=line.split('=',1);props.setdefault(key.strip(),[]).append(value.strip())
    def inspect(name,raw,context=None):
        proofs.append(systemd_unit_text(raw,old_uid,new_uid,context,
            system_scope=name in system_units,namespace_properties=combined.get(name)))

    edges={'Wants','Requires','Requisite','BindsTo','PartOf','Upholds','Before','After',
        'Conflicts','OnFailure','OnSuccess','Unit','Service','Slice','Also',
        'WantedBy','RequiredBy','UpheldBy'}
    pattern=r'[A-Za-z0-9_@.\\\\:~-]+[.](?:service|socket|timer|path|target|slice|scope|mount|automount|swap|device)'
    for name,raw,origin in records:
        if re.fullmatch(pattern,name) is None:
            inspect(name,raw)
            continue
        units.setdefault(name,[]).append((raw,origin))
        inspect(name,raw,name)
        if '@.' not in name:queue.append(name)
        # Literal activation references on templates matter even without an
        # instance. An unresolved instance-dependent edge is checked per instance.
        for line in systemd_lines(raw):
            if '=' not in line or line.lstrip().startswith(('#',';')):continue
            key,value=line.split('=',1);key=key.strip();value=value.strip()
            if key=='DefaultInstance':
                require('@.' in origin and '%' not in value and value
                    and re.fullmatch(r'[A-Za-z0-9_.\\\\:~-]+',value) is not None,'IDENTITY')
                queue.append(origin.replace('@.','@'+value+'.',1))
            if key in edges:
                for target in value.split():
                    if '%' in target and '@.' in name:
                        # Validate supported syntax now, bind it when instantiated.
                        systemd_expand(target,name.replace('@.','@review.',1))
                    else:queue.append(systemd_expand(target,name) if '%' in target else target)
    while queue:
        require(len(seen)+len(queue)<=16384,'IDENTITY')
        name=queue.pop()
        require(re.fullmatch(pattern,name) is not None and '@.' not in name,'IDENTITY')
        if name in seen:continue
        seen.add(name);require(len(seen)<=4096,'IDENTITY')
        stem,suffix=name.rsplit('.',1);prefix,mark,instance=stem.partition('@')
        applicable=units.get(name,[])+([] if not mark else units.get(prefix+'@.'+suffix,[]))
        if suffix in {'socket','timer','path'}:queue.append(stem+'.service')
        for raw,origin in applicable:
            inspect(prefix+'@.'+suffix if (raw,origin) in units.get(prefix+'@.'+suffix,[]) else name,raw,name)
            for line in systemd_lines(raw):
                if '=' not in line or line.lstrip().startswith(('#',';')):continue
                key,value=line.split('=',1)
                if key.strip() in edges:
                    queue.extend(systemd_expand(v,name) if '%' in v else v for v in value.split())
    return digest(canonical(dict(identities=proofs,instances=sorted(seen),fragments=[
        [name,origin,digest(raw)] for name,raw,origin in records])))


def systemd_identity_snapshot(old_uid,new_uid):
    """Read the system manager as well as all on-disk inputs.

    This is an intentionally conservative union, not a replacement precedence
    parser: even an overridden conflicting fragment is refused. An unavailable
    manager, custom search path, unresolved value or external fragment refuses.
    User-manager/opaque resources remain subject to the existing host review.
    """
    _systemd_require(not Path('/run/user/0/systemd').exists(),'ENVIRONMENT',identifier='systemd_manager_01')
    deadline=time.monotonic()+30
    def command(*args):
        _systemd_require(time.monotonic()<deadline,'ENVIRONMENT',identifier='systemd_manager_02')
        result=subprocess.run(['/usr/bin/systemctl','--system','--no-pager',*args],
            capture_output=True,timeout=5,env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8'})
        _systemd_require(result.returncode==0 and len(result.stdout)<=LIMIT,'IDENTITY',identifier='systemd_manager_03')
        return result.stdout.decode('utf-8',errors='strict')
    version=command('show','--property=Version','--value').strip()
    _systemd_require(re.match(r'255(?:[ .-]|$)',version) is not None,'ENVIRONMENT',identifier='systemd_manager_04')
    paths=command('show','--property=UnitPath','--value').strip().split()
    _systemd_require(paths and all(path in SYSTEMD_ROOTS for path in paths),'ENVIRONMENT',identifier='systemd_manager_05')
    rows=strict_json(command('list-units','--all','--output=json').encode())
    _systemd_require(type(rows) is list and len(rows)<=4096,'IDENTITY',identifier='systemd_manager_06')
    names=[]
    for row in rows:
        _systemd_require(type(row) is dict and type(row.get('unit')) is str,'IDENTITY',identifier='systemd_manager_07')
        name=row['unit']
        # Leading '-' is valid unit syntax (including the root mount). The show
        # command below separates every unit operand from options with '--'.
        _systemd_require(len(name)<=255
            and re.fullmatch(r'[A-Za-z0-9_@.\\:~-]+',name) is not None,'IDENTITY',identifier='systemd_manager_08')
        names.append(name)
    _systemd_require(len(set(names))==len(names),'IDENTITY',identifier='systemd_manager_09')
    observations=[]
    for offset in range(0,len(names),64):
        text=command('show','--all','--property=Id,LoadState,User,SocketUser,FragmentPath,DropInPaths,Group,SupplementaryGroups,PrivateUsers,DynamicUser,RootDirectory,RootImage','--',*sorted(names)[offset:offset+64])
        for block in text.strip().split('\n\n'):
            fields={}
            for line in block.splitlines():
                _systemd_require('=' in line,'IDENTITY',identifier='systemd_manager_10');key,value=line.split('=',1)
                _systemd_require(key not in fields and key in {'Id','LoadState','User','SocketUser','FragmentPath','DropInPaths','Group','SupplementaryGroups','PrivateUsers','DynamicUser','RootDirectory','RootImage'},'IDENTITY',identifier='systemd_manager_11')
                fields[key]=value
            _systemd_require({'Id','LoadState','FragmentPath','DropInPaths'}<=set(fields)
                and fields['LoadState'] in {'loaded','masked','not-found'},'IDENTITY',identifier='systemd_manager_12')
            for key in ('User','SocketUser'):
                if key in fields:systemd_uid_value(fields[key],old_uid,new_uid)
            _systemd_require(not fields.get('RootDirectory') and not fields.get('RootImage'),'ENVIRONMENT',identifier='systemd_manager_13')
            if 'User' in fields:
                _systemd_require({'Group','PrivateUsers','DynamicUser'}<=set(fields),'IDENTITY',identifier='systemd_manager_14')
            mode=fields.get('PrivateUsers','no').lower()
            _systemd_require(mode in {'no','false','off','0','yes','true','on','1'},'ENVIRONMENT',identifier='systemd_manager_15')
            if mode in {'yes','true','on','1'}:
                _systemd_require(fields.get('DynamicUser','no').lower() in {'no','false','off','0'}
                    and bool(fields['FragmentPath']),'ENVIRONMENT',identifier='systemd_manager_16')
            for path in [fields['FragmentPath'],*fields['DropInPaths'].split()]:
                if path:_systemd_require(systemd_resource(Path(path)) and '\\' not in path,'IDENTITY',identifier='systemd_manager_17')
            observations.append(fields)
    _systemd_require(len(observations)==len(names) and {v['Id'] for v in observations}==set(names),'IDENTITY',identifier='systemd_manager_18')
    return digest(canonical(dict(version=version,paths=paths,units=sorted(observations,key=lambda v:v['Id']))))



def systemd_link_fingerprint(path):
    value=path.lstat()
    require(stat.S_ISLNK(value.st_mode) and value.st_uid==0 and value.st_nlink==1,'OWNERSHIP')
    parent=directory(path.parent)
    try:
        info=os.fstat(parent)
        target=os.readlink(path)
        require(len(target)<=4096,'IDENTITY')
        after=path.lstat()
        fields=('st_dev','st_ino','st_uid','st_gid','st_mode','st_nlink','st_mtime_ns','st_ctime_ns')
        require(all(getattr(value,k)==getattr(after,k) for k in fields),'IDENTITY')
        return dict(path=str(path),target=target,link=[getattr(value,k) for k in fields],
            parent=[info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode])
    finally:os.close(parent)


def systemd_absence(path,seen=(),*,allowed_units=None):
    """Descriptor-validated absence chain; permission/loop errors are not absence."""
    path=Path(os.path.normpath(str(path)))
    require(path.is_absolute() and len(seen)<16 and str(path) not in seen,'IDENTITY')
    current=Path('/')
    for position,part in enumerate(path.parts[1:]):
        current=current/part
        try:value=current.lstat()
        except FileNotFoundError:
            fd=directory(current.parent)
            try:
                parent=os.fstat(fd)
                return dict(missing=str(current),tail=list(path.parts[position+2:]),
                    parent=[parent.st_dev,parent.st_ino,parent.st_uid,parent.st_gid,parent.st_mode,
                        parent.st_mtime_ns,parent.st_ctime_ns])
            finally:os.close(fd)
        if stat.S_ISLNK(value.st_mode):
            link=systemd_link_fingerprint(current)
            target=Path(link['target'])
            target=target if target.is_absolute() else current.parent/target
            if current.suffix in {'.service','.socket','.target','.timer','.path','.mount','.automount','.swap','.slice','.device'}:
                require(allowed_units is not None and current.name in allowed_units and target.name in allowed_units,'IDENTITY')
                require(any(Path(os.path.normpath(str(target))).is_relative_to(Path(root)) for root in SYSTEMD_ROOTS),'ENVIRONMENT')
            result=systemd_absence(target.joinpath(*path.parts[position+2:]),(*seen,str(path)),allowed_units=allowed_units)
            require(systemd_link_fingerprint(current)==link,'IDENTITY')
            return dict(link=link,absence=result)
        if current!=path:require(stat.S_ISDIR(value.st_mode),'IDENTITY')
    require(False,'IDENTITY')  # Existing alternative, mask or fragment: not absence.


def systemd_manager_resolution():
    """Non-loading manager observations: never LoadUnit/show a missing unit."""
    def command(*args):
        result=subprocess.run(['/usr/bin/systemctl','--system','--no-pager',*args],
            capture_output=True,timeout=5,env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8'})
        require(result.returncode==0 and len(result.stdout)<=LIMIT,'IDENTITY')
        return result.stdout
    version=command('show','--property=Version','--value').decode().strip()
    require(re.match(r'255(?:[ .-]|$)',version) is not None,'ENVIRONMENT')
    paths=command('show','--property=UnitPath','--value').decode().strip().split()
    require(0<len(paths)<=64 and all(p in SYSTEMD_ROOTS and '/user' not in p and '/xdg/' not in p for p in paths),'ENVIRONMENT')
    units=strict_json(command('list-units','--all','--output=json'))
    raw_jobs=command('list-jobs','--no-legend','--plain').decode('utf-8',errors='strict')
    jobs=[]
    for line in raw_jobs.splitlines():
        fields=line.split()
        require(len(fields)==4 and fields[0].isdecimal()
            and re.fullmatch(r'[A-Za-z0-9_@.\\\\:~-]+',fields[1]) is not None
            and all(re.fullmatch(r'[a-z-]+',v) is not None for v in fields[2:]),'IDENTITY')
        jobs.append(dict(id=int(fields[0]),unit=fields[1],type=fields[2],state=fields[3]))
    require(type(units) is list and len(units)<=4096 and type(jobs) is list and len(jobs)<=4096,'IDENTITY')
    return dict(version=version,paths=paths,units=units,jobs=jobs)


def systemd_inactive_link(path):
    """Prove present non-resolution, not permanent irrelevance or executable identity."""
    path=Path(path)
    _systemd_require(path.suffix in {'.service','.socket','.target','.timer','.path','.mount','.automount','.swap','.slice','.device'}
        and any(path.is_relative_to(Path(root)) for root in SYSTEMD_ROOTS
            if '/user' not in root and '/xdg/' not in root),'ENVIRONMENT',identifier='systemd_link_01')
    link=systemd_link_fingerprint(path)
    target=Path(link['target']);target=target if target.is_absolute() else path.parent/target
    target=Path(os.path.normpath(str(target)))
    _systemd_require(any(target.is_relative_to(Path(root)) for root in SYSTEMD_ROOTS),'ENVIRONMENT',identifier='systemd_link_02')
    names={path.name,target.name}
    for name in tuple(names):
        if '@' in name:
            stem,suffix=name.rsplit('.',1);names.add(stem.partition('@')[0]+'@.'+suffix)
    _systemd_require(all(re.fullmatch(r'[A-Za-z0-9_@.\\:~-]+',n) is not None for n in names),'IDENTITY',identifier='systemd_link_03')
    manager=systemd_manager_resolution()
    def states(snapshot):
        result=[]
        for item in snapshot['units']:
            _systemd_require(type(item) is dict and type(item.get('unit')) is str,'IDENTITY',identifier='systemd_link_04')
            if item['unit'] not in names:continue
            _systemd_require(item.get('load')=='not-found' and item.get('active')=='inactive'
                and item.get('sub')=='dead' and not item.get('following')
                and item.get('job') in {None,'',0,'0'},'LIFECYCLE',identifier='systemd_link_05')
            result.append(item)
        for job in snapshot['jobs']:
            _systemd_require(type(job) is dict and type(job.get('unit')) is str,'IDENTITY',identifier='systemd_link_06')
            _systemd_require(job['unit'] not in names,'LIFECYCLE',identifier='systemd_link_07')
        return sorted(result,key=lambda v:v['unit'])
    observed=states(manager)
    candidates={str(path),str(target)}
    candidates.update(str(Path(root)/name) for root in manager['paths'] for name in names)
    _systemd_require(len(candidates)<=260,'IDENTITY',identifier='systemd_link_08')
    missing={name:systemd_absence(Path(name),allowed_units=names) for name in sorted(candidates)}
    second=systemd_manager_resolution()
    _systemd_require(second['version']==manager['version'] and second['paths']==manager['paths']
        and states(second)==observed,'IDENTITY',identifier='systemd_link_09')
    _systemd_require({name:systemd_absence(Path(name),allowed_units=names) for name in sorted(candidates)}==missing
        and systemd_link_fingerprint(path)==link,'IDENTITY',identifier='systemd_link_10')
    return dict(classification='inactive-unresolvable',link=link,search=manager['paths'],
        version=manager['version'],states=observed,absence=missing)


def systemd_unit_link(path):
    """Shared collector path; no fabricated fragment is returned for absent units."""
    try:target=path.resolve(strict=True)
    except FileNotFoundError:return None,None,systemd_inactive_link(path)
    # ELOOP, permission failures and other errors deliberately propagate.
    if target==Path('/dev/null'):return None,None,None
    raw=read(target,1000000)
    systemd_alias_identity(raw,systemd_unit_name(path),systemd_unit_name(target))
    return raw,systemd_unit_name(target),None

def identity_admission_feedback(old_uid,new_uid,protected_gids):
    """Read-only developer gate; never authorization or complete host eligibility.

    Invoke production readers/validators without changing their refusal policy.
    Independent link failures do not hide the aggregate/manager refusal. Missing
    records make the result incomplete, not an acceptable partial inventory.
    The caller must impose an outer timeout: this deadline is cooperative.
    """
    started=time.monotonic(); deadline=started+180
    require(os.name=='posix' and os.geteuid()==0,'OWNERSHIP')
    require(Path('/proc/self/ns/user').stat().st_ino==Path('/proc/1/ns/user').stat().st_ino,'OWNERSHIP')
    require(type(old_uid) is int and type(new_uid) is int
        and 0<old_uid<2**32-1 and 0<new_uid<2**32-1 and old_uid!=new_uid,'CONFIG')
    require(type(protected_gids) in {tuple,list} and 0<len(protected_gids)<=32
        and all(type(n) is int and 0<n<2**32-1 for n in protected_gids),'CONFIG')
    counts={};records=[];system=set();other=set();visited=set();links=[]
    sampled=0;files=0;incomplete=False
    def note(stage,category,code,reason='unknown'):
        reason=reason if type(reason) is str and reason in REFUSAL_CHECKS else 'unknown'
        key=(stage,category,code,reason);counts[key]=min(4096,counts.get(key,0)+1)
    def check(stage,call):
        nonlocal incomplete
        if time.monotonic()>=deadline:
            incomplete=True;note(stage,'budget_exhausted','ENVIRONMENT');return None
        result=None
        try:result=call()
        except ReviewRefused as error:
            incomplete=True
            code=error.code if error.code in CODES else 'UNKNOWN'
            category={'OWNERSHIP':'conflict','ENVIRONMENT':'unsupported'}.get(code,'refused')
            note(stage,category,code,refusal_details(error)['check'])
        except (FileNotFoundError,PermissionError,OSError,subprocess.SubprocessError):
            incomplete=True;note(stage,'unavailable','UNKNOWN')
        except Exception:
            incomplete=True;note(stage,'unavailable','UNKNOWN')
        # A validator may exhaust the budget internally before returning.
        if time.monotonic()>=deadline:
            incomplete=True;note(stage,'budget_exhausted','ENVIRONMENT');return None
        return result
    check('manager',lambda:systemd_identity_snapshot(old_uid,new_uid))
    def processes():
        nonlocal sampled,incomplete
        pids=sorted(p for p in Path('/proc').iterdir() if p.name.isdigit())
        require(len(pids)<=MAX_PROCESSES,'ENVIRONMENT')
        for path in pids:
            if time.monotonic()>=deadline:
                incomplete=True;note('processes','budget_exhausted','ENVIRONMENT');return
            sample=check('process_sample',lambda:process_identity(int(path.name)))
            if sample is None:continue
            sampled+=1
            if {old_uid,new_uid}&set(sample['uids']) or set(protected_gids)&set(sample['gids']+sample['groups']):
                note('processes','conflict','LIFECYCLE')
    check('processes',processes)
    suffixes={'.service','.socket','.timer','.path','.target','.mount','.automount','.slice','.swap','.scope','.device','.conf'}
    def collect():
        nonlocal files,incomplete
        for folder in SYSTEMD_ROOTS:
            base=Path(folder)
            # lstat distinguishes absence from unreadable roots and broken links.
            try:base.lstat()
            except FileNotFoundError:continue
            actual=base.resolve(strict=True)
            if actual in visited:continue
            visited.add(actual)
            def fail(error):raise error
            for directory,names,leaves in os.walk(base,followlinks=False,onerror=fail):
                for name in sorted(names+leaves):
                    files+=1
                    if files>16384 or time.monotonic()>=deadline:
                        incomplete=True;note('inventory','budget_exhausted','ENVIRONMENT');return
                    path=Path(directory)/name
                    if path.suffix not in suffixes or (path.is_dir() and not path.is_symlink()):continue
                    def fragment():
                        before=path.lstat();origin=systemd_unit_name(path)
                        if stat.S_ISLNK(before.st_mode):
                            raw,origin,absence=systemd_unit_link(path)
                            links.append((path,raw,origin,absence))
                        else:raw=bounded_bytes(path,1000000)
                        after=path.lstat()
                        # Reading may update atime; it is not identity/config drift.
                        def stable(value):
                            return (value.st_dev,value.st_ino,value.st_uid,value.st_gid,
                                value.st_mode,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
                        if stable(before)!=stable(after):
                            note('inventory','observation_drift','IDENTITY');return None
                        return raw,origin
                    result=check('link' if path.is_symlink() else 'fragment',fragment)
                    if result is None:incomplete=True;continue
                    raw,origin=result
                    if raw is None:continue
                    if len(records)>=4096:
                        incomplete=True;note('inventory','budget_exhausted','ENVIRONMENT');return
                    unit=systemd_unit_name(path);records.append((unit,raw,origin))
                    (system if '/user' not in folder and '/xdg/' not in folder else other).add(unit)
        for path,raw,origin,absence in links:
            second=check('link_repeat',lambda:systemd_unit_link(path))
            if second!=(raw,origin,absence):
                incomplete=True;note('link_repeat','observation_drift','IDENTITY')
    check('inventory',collect)
    if records:check('aggregate',lambda:systemd_check_units(records,old_uid,new_uid,system_units=system-other))
    else:incomplete=True;note('inventory','unavailable','UNKNOWN')
    finished=time.monotonic()
    if finished>=deadline:
        incomplete=True;note('final','budget_exhausted','ENVIRONMENT')
    satisfied=not counts and not incomplete
    # Fixed categories and bounded counts only; no paths, names, IDs or exception text.
    return dict(schema=1,release_acceptance=False,full_host_eligibility=False,
        scope='production-systemd-and-process-admission',execution_completed=True,
        evidence_complete=not incomplete,complete=not incomplete,predicates_satisfied=satisfied,
        eligible=satisfied,elapsed_ms=max(0,int((finished-started)*1000)),
        process_samples=min(sampled,MAX_PROCESSES),unit_records=len(records),
        refusals=[dict(stage=s,category=c,code=k,reason=r,count=n) for (s,c,k,r),n in sorted(counts.items())])


def identity_evidence(runtime,boundary,new_uid,old_uid,review_path,store):
    """Conservative dedicated-host profile; unknown categories fail closed.

    No data/key contents are scanned. The review explicitly excludes opaque
    UID-bearing applications and unmanaged account resources. It is not an
    assertion of exhaustive arbitrary-host inventory by a hash alone.
    """
    import pwd,grp
    require(os.name=='posix' and os.geteuid()==0 and type(new_uid) is int and 0<new_uid<2**32-1,'OWNERSHIP')
    review=strict_json(private_read(review_path,32768))
    require(set(review)=={'ack','mounts','procedure','scope'} and review['ack']==IDENTITY_REVIEW
        and review['scope']==['local-nss','all-visible-filesystem-metadata-acls','proc-identities','systemd-cron','no-opaque-account-resources'],'APPROVAL_REQUIRED')
    mounts=bounded_bytes('/proc/self/mountinfo',1000000)
    require(review['mounts']==digest(mounts),'IDENTITY')
    supported={'ext4','xfs','btrfs','tmpfs','devtmpfs','overlay','proc','sysfs','cgroup2','securityfs','debugfs','tracefs','pstore','bpf','devpts','mqueue','hugetlbfs','fusectl','configfs','efivarfs','binfmt_misc','ramfs','nsfs'}
    for line in mounts.decode().splitlines():
        before,after=line.split(' - ',1); require(after.split()[0] in supported,'ENVIRONMENT')
        if after.split()[0]=='proc':require(before.split()[4]=='/proc' or before.split()[4].startswith('/proc/'),'ENVIRONMENT')
    tool=Path('/usr/sbin/usermod'); info=tool.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,'OWNERSHIP')
    procedure=digest(canonical(dict(version=1,binary=digest(bounded_bytes(tool,1000000)),
        argv=['/usr/sbin/usermod','--uid',str(new_uid),'evote_voting'])))
    require(review['procedure']==procedure,'APPROVAL_REQUIRED')
    switch=read(Path('/etc/nsswitch.conf'),65536).decode()
    for key in ('passwd','group'):
        backends=next(line.split(':',1)[1].split('#',1)[0].split() for line in switch.splitlines() if line.startswith(key+':'))
        require(backends and set(backends)<={'files','systemd'},'ENVIRONMENT')
    accounts,entries,groups=identity_accounts(runtime)
    require(all(p.pw_uid!=new_uid or p.pw_name=='evote_voting' for p in entries),'IDENTITY')
    require(new_uid not in {v[0] for k,v in accounts.items() if k!='voting'} and new_uid not in range(61184,65536),'IDENTITY')
    uidset,gidset,domains=database_identity(boundary,live=False)
    require(not uidset & ({v[0] for k,v in accounts.items() if k!='voting'}|{new_uid})
        and not gidset & {v[1] for v in accounts.values()},'IDENTITY')
    ranges=[]
    for name in ('/etc/subuid','/etc/subgid'):
        for row in read(Path(name),1000000).decode().splitlines():
            if not row.strip():continue
            parts=row.split(':'); require(len(parts)==3,'IDENTITY'); a,n=map(int,parts[1:]); require(a>=0 and n>0,'IDENTITY')
            if name.endswith('subuid'):ranges.append((a,a+n))
    pids=sorted(p.name for p in Path('/proc').iterdir() if p.name.isdigit());require(len(pids)<=MAX_PROCESSES,'IDENTITY')
    service_uids={v[0] for v in accounts.values()}|{old_uid,new_uid}
    service_gids={v[1] for v in accounts.values()}
    for pid in pids:
        try:sample=process_identity(int(pid))
        except FileNotFoundError:raise ReviewRefused('IDENTITY') from None
        require(not service_uids&set(sample['uids']) and not service_gids&set(sample['gids']+sample['groups']),'LIFECYCLE')
        for raw in sample['maps']:
            require(bool(raw.splitlines()),'IDENTITY')
            map_identity(raw,int(raw.splitlines()[0].split()[0]))
        for row in sample['maps'][0].splitlines():
            inside,outside,count=map(int,row.split()); require(count>0 and min(inside,outside)>=0,'IDENTITY')
            if inside!=outside:ranges.append((outside,outside+count))
    require(not any(a<=new_uid<b for a,b in ranges),'IDENTITY')
    # Local account tools may modify passwd and its exact backup, not other NSS
    # databases. Store only root-private observations; never print file content.
    passwd=read(Path('/etc/passwd'),1000000).decode().splitlines()
    rows=[line.split(':') for line in passwd]
    require(all(len(row)==7 and row[1] in {'x','!','*'} for row in rows),'IDENTITY')
    voting=next(row for row in rows if row[0]=='evote_voting')
    require(int(voting[2])==runtime['accounts']['voting'][0] and voting[5]=='/nonexistent'
        and not Path(voting[5]).exists(),'OWNERSHIP')
    for path in ('/var/mail/evote_voting','/var/spool/mail/evote_voting','/var/spool/cron/crontabs/evote_voting',
        '/var/lib/systemd/linger/evote_voting','/run/user/'+str(old_uid),'/run/user/'+str(new_uid),
        '/var/log/lastlog','/var/log/faillog','/run/faillock/evote_voting','/var/lib/faillock/evote_voting',
        '/run/nscd/socket','/var/cache/nscd/passwd','/var/db/nscd/passwd','/var/lib/AccountsService/users/evote_voting'):
        require(not Path(path).exists() and not Path(path).is_symlink(),'OWNERSHIP')
    lock=Path('/etc/.pwd.lock')
    if lock.exists() or lock.is_symlink():
        value=lock.lstat()
        require(stat.S_ISREG(value.st_mode) and value.st_uid==0 and value.st_gid==0 and value.st_nlink==1
            and stat.S_IMODE(value.st_mode)==0o600 and value.st_size==0,'OWNERSHIP')
    nss={name:digest(read(Path('/etc')/name,1000000)) for name in ('group','gshadow','shadow','subuid','subgid','nsswitch.conf')}
    domains=[Path(d) for d in domains]; require(all(d.is_absolute() and not d.is_symlink() for d in domains),'OWNERSHIP')
    systemd=systemd_identity_snapshot(old_uid,new_uid)
    metadata={'@systemd':systemd}; unit_records=[]; system_units=set(); non_system_units=set(); absent_links={}; deadline=time.monotonic()+300; count=0
    control={Path(store),Path(runtime['registry_directory'])}
    ignored={Path('/etc/passwd'),Path('/etc/passwd-'),Path('/etc/.pwd.lock')}
    def error(_):raise ReviewRefused('OWNERSHIP')
    for folder,names,files in os.walk('/',topdown=True,followlinks=False,onerror=error):
        base=Path(folder)
        if base==Path('/proc'):names[:]=[];continue
        for name in sorted(names+files):
            path=base/name;count+=1;require(count<=MAX_FS_ENTRIES and time.monotonic()<deadline,'ENVIRONMENT')
            before=path.lstat();acl=[]
            for key in ('system.posix_acl_access','system.posix_acl_default'):
                try:data=os.getxattr(path,key,follow_symlinks=False)
                except OSError as e:
                    require(e.errno in {errno.ENODATA,errno.ENOTSUP,errno.EOPNOTSUPP},'OWNERSHIP');data=b''
                require(len(data)<=4096,'OWNERSHIP')
                if data:
                    require(len(data)>=4 and (len(data)-4)%8==0 and struct.unpack('<I',data[:4])[0]==2,'OWNERSHIP')
                    for off in range(4,len(data),8):
                        tag,perms,number=struct.unpack('<HHI',data[off:off+8]);require(tag in {1,2,4,8,16,32} and perms<=7,'OWNERSHIP')
                        if tag==2:
                            require(number!=new_uid,'OWNERSHIP')
                            require(number!=old_uid or any(path.is_relative_to(d) for d in domains),'OWNERSHIP')
                acl.append(digest(data))
            require(before.st_uid!=new_uid and (before.st_uid!=old_uid or any(path.is_relative_to(d) for d in domains)),'OWNERSHIP')
            after=path.lstat();require((before.st_dev,before.st_ino,before.st_uid,before.st_gid,before.st_mode)==
                (after.st_dev,after.st_ino,after.st_uid,after.st_gid,after.st_mode),'IDENTITY')
            if path not in ignored and not any(path==c or path.is_relative_to(c) for c in control):
                metadata[str(path)]=[before.st_uid,before.st_gid,before.st_mode,acl]
            if any(path.is_relative_to(Path(root)) for root in SYSTEMD_ROOTS
                if '/user' not in root and '/xdg/' not in root):
                system_units.add(systemd_unit_name(path))
            unit=systemd_resource(path) and path.suffix in {'.service','.socket','.timer','.path','.target','.mount','.automount','.slice','.swap','.conf'}
            if unit and systemd_unit_name(path) not in system_units:non_system_units.add(systemd_unit_name(path))
            cron=path==Path('/etc/crontab') or any(path.is_relative_to(Path(d)) for d in (
                '/etc/cron.d','/etc/cron.hourly','/etc/cron.daily','/etc/cron.weekly','/etc/cron.monthly','/var/spool/cron'))
            if unit and stat.S_ISLNK(before.st_mode):
                raw,origin,absence=systemd_unit_link(path)
                if absence is not None:
                    absent_links[str(path)]=absence
                    metadata[str(path)].append(digest(canonical(absence)))
                elif raw is not None:
                    unit_records.append((systemd_unit_name(path),raw,origin))
                    metadata[str(path)].append(digest(raw))
            elif stat.S_ISREG(before.st_mode) and (unit or cron):
                raw=bounded_bytes(path,1000000)
                if unit:unit_records.append((systemd_unit_name(path),raw,systemd_unit_name(path)))
                else:
                    text=raw.decode('utf-8',errors='strict')
                    require('evote_voting' not in text and re.search(r'(?m)^\\s*(?:User|UID)\\s*=\\s*'+str(old_uid)+r'\\s*$',text) is None,'OWNERSHIP')
                if str(path) in metadata:metadata[str(path)].append(digest(raw))
    metadata['@systemd-activation']=systemd_check_units(unit_records,old_uid,new_uid,system_units=system_units-non_system_units)
    require(all(systemd_inactive_link(Path(path))==proof for path,proof in absent_links.items()),'IDENTITY')
    require(systemd_identity_snapshot(old_uid,new_uid)==systemd,'IDENTITY')
    require(bounded_bytes('/proc/self/mountinfo',1000000)==mounts,'IDENTITY')
    require(identity_accounts(runtime)[0]==accounts,'IDENTITY')
    passwd_metadata=nss_file_metadata(Path('/etc/passwd'))
    require(passwd_metadata[3]==digest(b''),'OWNERSHIP')  # No untested account-tool ACL copying.
    return dict(approval=runtime['approval'],review=digest(canonical(review)),accounts=accounts,
        nss=nss,passwd=rows,passwd_meta=passwd_metadata,filesystem=digest(canonical(metadata)),mounts=digest(mounts),
        procedure=review['procedure'],boundary=digest(canonical(boundary)))


def nss_file_metadata(path):
    value=path.lstat()
    require(stat.S_ISREG(value.st_mode) and value.st_uid==0 and value.st_nlink==1 and not value.st_mode&0o022,'OWNERSHIP')
    try:acl=os.getxattr(path,'system.posix_acl_access',follow_symlinks=False)
    except OSError as e:
        require(e.errno in {errno.ENODATA,errno.ENOTSUP,errno.EOPNOTSUPP},'OWNERSHIP');acl=b''
    after=path.lstat();require((value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid)==
        (after.st_dev,after.st_ino,after.st_mode,after.st_uid,after.st_gid),'IDENTITY')
    return [value.st_uid,value.st_gid,stat.S_IMODE(value.st_mode),digest(acl)]


def evidence_contract(value,runtime):
    require(type(value) is dict and set(value)=={'approval','review','accounts','nss','passwd','passwd_meta','filesystem','mounts','procedure','boundary'},'CONFIG')
    require(value['approval']==runtime['approval'] and all(type(value[k]) is str and HEX.fullmatch(value[k])
        for k in ('review','filesystem','mounts','procedure','boundary')),'IDENTITY')
    expected=dict(runtime['accounts']);expected.update({'relay_'+k:v for k,v in runtime['relay_accounts'].items()})
    require(type(value['accounts']) is dict and set(value['accounts'])==set(expected),'IDENTITY')
    for name,pair in expected.items():
        account=value['accounts'][name]
        require(type(account) is list and len(account)==5 and canonical(account[:2])==canonical(pair)
            and account[2]=='/nonexistent' and account[3] in {'/usr/sbin/nologin','/bin/false'} and account[4]==[],'IDENTITY')
    require(type(value['nss']) is dict and set(value['nss'])=={'group','gshadow','shadow','subuid','subgid','nsswitch.conf'}
        and all(type(v) is str and HEX.fullmatch(v) for v in value['nss'].values()),'IDENTITY')
    require(type(value['passwd']) is list and value['passwd'] and len(value['passwd'])<=10000,'IDENTITY')
    m=value['passwd_meta'];require(type(m) is list and len(m)==4 and m[0]==0 and type(m[0]) is int
        and type(m[1]) is int and 0<=m[1]<2**32-1 and type(m[2]) is int and 0<=m[2]<=0o7777 and not m[2]&0o022
        and type(m[3]) is str and HEX.fullmatch(m[3]),'IDENTITY')
    for row in value['passwd']:
        require(type(row) is list and len(row)==7 and all(type(v) is str for v in row)
            and row[1] in {'x','!','*'} and row[2].isdigit() and row[3].isdigit(),'IDENTITY')
    names=[v[0] for v in value['passwd']];require(len(set(names))==len(names),'IDENTITY')
    voter=next(row for row in value['passwd'] if row[0]=='evote_voting')
    require([int(voter[2]),int(voter[3])]==runtime['accounts']['voting'] and voter[5]=='/nonexistent'
        and voter[6]==value['accounts']['voting'][3],'IDENTITY')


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
  if op in ('contract','guest','observe-boot','boundary-stopped','boundary-live'):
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
   if op in ('boundary-stopped','boundary-live'):
    from deployment.local_runtime_boundary import OwnedContainers,Approval,verify_vm,command,DOCKER_PREFIX
    from deployment.local_demo_policy import database_spec
    verify_vm(p,Approval(**value['approval']))
    owned=OwnedContainers(p,Approval(**value['approval']),value['containers'])
    info=json.loads(command(DOCKER_PREFIX+['info','--format','{{json .}}']))
    image=owned.inspect('--type=image',p['postgres_image'])
    paths=[]
    for v in image.get('GraphDriver',{}).get('Data',{}).values():
     if isinstance(v,str):paths.extend(x for x in v.split(':') if x.startswith('/'))
    result={}
    for kind in ('ra','voting'):
     actual,_=owned._verified_container(kind,running=op=='boundary-live')
     volume=owned.inspect('--type=volume',database_spec(p,kind)['volume'])
     stat=Path(volume['Mountpoint']).stat()
     network=actual['NetworkSettings']['Networks'][p['network']]['NetworkID']
     result[kind]=dict(id=actual['Id'],pid=actual['State']['Pid'],running=actual['State']['Running'],
      userns=actual['HostConfig'].get('UsernsMode',''),volume=volume['Mountpoint'],image_paths=paths,
      started=actual['State']['StartedAt'],network=network,image_id=actual['Image'],
      volume_identity=dict(metadata=volume,inode=[stat.st_dev,stat.st_ino,stat.st_uid,stat.st_gid]))
    value=dict(containers=result,daemon=info['SecurityOptions'],docker_root=info['DockerRootDir'])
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
    def locked(self, *, controller=True, identity_transaction=False):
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
            if not identity_transaction:self.identity_gate()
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
        if set(descriptor)=={'schema','identity','release','plan_digest','profile','files','parent','authorization','derived_from','boot'}:
            require(type(descriptor['schema']) is int and descriptor['schema']==2,'CONFIG')
            return self.check_identity_generation(name,descriptor,seen)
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
        self.identity_gate()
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
        if (self.root/'identity-intent.json').exists():
            intent=strict_json(private_read(self.root/'identity-intent.json'))
            if (self.root/'identity-complete.json').exists():
                self.identity_gate()
                approved=strict_json(private_read(self.path(intent['generation'])/'evote-local-runtime.json'))
                candidate=strict_json(private_read(self.path(name)/'evote-local-runtime.json'))
                require(self.identity_origin(name)==intent['generation']
                    and canonical(candidate['accounts'])==canonical(approved['accounts'])
                    and canonical(candidate['relay_accounts'])==canonical(approved['relay_accounts']),'IDENTITY')
            else:
                require(name==intent['generation'] and (self.root/'identity-host.json').exists(),'LIFECYCLE')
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
        self.identity_gate()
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
        self.identity_gate()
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
        self.identity_gate()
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
        self.identity_gate()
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
        self.identity_gate()
        with diagnostic_check('recover_active_1'):
            name,_=self.active(); _,_,runtime=self.verify(name,python); quiescent(runtime)
        with diagnostic_check('recover_audit_2'):
            self.audit('RECONCILED',name)
        return name

    def launch(self,python,gate_fd,action='run'):
        # Caller holds generation gate, NOT controller.lock: historical child
        # acquires that same existing lock itself. Gate held until child exits.
        require(action in {'run','start-containers','stop-containers'},'CONFIG')
        self.identity_gate()
        with diagnostic_check('launch_active_1'):
            name,_=self.active(); descriptor,_,runtime=self.verify(name,python)
        path=self.path(name)
        if action=='run':
            boundary=self.boundary(name,python,live=True)
            runtime_isolation(runtime,boundary,live=True)
            quiescent(runtime)
            require(self.boundary(name,python,live=True)==boundary,'IDENTITY')
        elif action=='start-containers':
            # Database-only approval, not application permission. A stopped
            # remapped container need not already have a live UID map.
            identity_accounts(runtime); quiescent(runtime)
            self.boundary(name,python,live=False)
        # Stop deliberately needs neither live identity separation nor
        # maintenance UID quiescence. The selected controller retains all of
        # its owned-resource, listener, confirmation and credential checks.
        command=[str(python),'-I','-B',str(Path(descriptor['release']['root'])/'scripts/local_demo_runtime.py'),
            action,'--public-plan',str(path/'evote-local-demo-plan.json'),
            '--public-runtime',str(path/'evote-local-runtime.json')]
        return managed_child(command,descriptor['release']['root'],gate_fd=gate_fd)

    def boundary(self,name,python,*,live):
        descriptor=self.check(name); path=self.path(name)
        value=probe(descriptor['release'],python,'boundary-live' if live else 'boundary-stopped',
            path/'evote-local-demo-plan.json',path/'evote-local-runtime.json')
        runtime=strict_json(private_read(path/'evote-local-runtime.json'))
        require(set(value)=={'containers','daemon','docker_root'} and set(value['containers'])=={'ra','voting'},'IDENTITY')
        require(all(value['containers'][k]['id']==runtime['containers'][k] for k in ('ra','voting')),'IDENTITY')
        require(type(value['daemon']) is list and all(type(n) is str for n in value['daemon']),'IDENTITY')
        root=Path(value['docker_root']);require(root.is_absolute() and not root.is_symlink(),'OWNERSHIP')
        for item in value['containers'].values():
            for d in [item['volume'],*item['image_paths']]:
                p=Path(d);require(p.is_absolute() and '..' not in p.parts and p.is_relative_to(root),'OWNERSHIP')
        return value

    def identity_gate(self):
        intent=self.root/'identity-intent.json'; complete=self.root/'identity-complete.json'
        found=any(p.name.startswith('identity-') for p in self.root.iterdir())
        owner=self.registry/'identity-owner.json'
        if not found and not owner.exists() and not owner.is_symlink():return
        require(owner.exists(),'LIFECYCLE')
        require(intent.exists() and complete.exists(),'LIFECYCLE')
        record=self.identity_intent(); final=strict_json(private_read(complete))
        require(set(final)=={'intent','generation','descriptor','audit'} and final['intent']==digest(canonical(record)),'IDENTITY')
        require(final['generation']==record['generation'] and final['descriptor']==digest(private_read(self.path(final['generation'])/'ready.json')),'IDENTITY')
        require(final['audit']==digest(private_read(self.root/'identity-audit.json')),'IDENTITY')
        audit=strict_json(private_read(self.root/'identity-audit.json'))
        require(audit==dict(event='IDENTITY_COMMITTED',transaction=record['request']['transaction'],
            generation=final['generation'],descriptor=final['descriptor']),'IDENTITY')
        self.check(final['generation'])
        selected,selected_descriptor=self.active()
        approved=strict_json(private_read(self.path(final['generation'])/'evote-local-runtime.json'))
        actual=strict_json(private_read(self.path(selected)/'evote-local-runtime.json'))
        require(self.identity_origin(selected)==final['generation']
            and selected_descriptor['profile']==record['request']['profile']
            and canonical(actual['accounts'])==canonical(approved['accounts'])
            and canonical(actual['relay_accounts'])==canonical(approved['relay_accounts']),'IDENTITY')

    def identity_intent(self):
        value=strict_json(private_read(self.root/'identity-intent.json'))
        require(type(value) is dict and set(value)=={'request','evidence','generation'},'CONFIG')
        r=value['request']
        require(type(r) is dict,'CONFIG')
        owner=strict_json(private_read(self.registry/'identity-owner.json',4096))
        require(type(owner) is dict and set(owner)=={'store','transaction','intent','profile'}
            and owner['store']==str(self.root) and owner['transaction']==r.get('transaction')
            and owner['profile']==r.get('profile') and owner['intent']==digest(canonical(value)),'IDENTITY')
        fields={'action','old_plan','new_plan','profile','release','contract','guest','transaction','generation','origin',
            'origin_descriptor','old_contract','old_uid','new_uid','gid','evidence','review','procedure'}
        require(type(r) is dict and set(r)==fields and r['action']=='IDENTITY_BEGIN','CONFIG')
        require(all(type(r[k]) is str and re.fullmatch('[0-9a-f]{32}',r[k]) for k in ('transaction','generation','origin'))
            and value['generation']==r['generation'] and r['origin']!=r['generation'],'IDENTITY')
        require(all(type(r[k]) is str and HEX.fullmatch(r[k]) for k in ('old_plan','new_plan','release','contract','origin_descriptor','old_contract','evidence','procedure'))
            and r['old_plan']==r['new_plan'] and r['evidence']==digest(canonical(value['evidence'])),'IDENTITY')
        require(type(value['evidence']) is dict and r['procedure']==value['evidence'].get('procedure'),'IDENTITY')
        require(all(type(r[k]) is int and 0<r[k]<2**32-1 for k in ('old_uid','new_uid','gid')) and r['old_uid']!=r['new_uid'],'IDENTITY')
        require(type(r['profile']) is str and re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',r['profile'])
            and type(r['review']) is str and Path(r['review']).is_absolute() and '..' not in Path(r['review']).parts,'IDENTITY')
        for path in self.root.iterdir():
            if not path.name.startswith('identity-') or path.name in IDENTITY_PHASES:continue
            match=re.fullmatch('identity-resume-([0-9a-f]{32})[.]json',path.name)
            require(match is not None,'CONFIG')
            event=strict_json(private_read(path))
            fields={'action','transaction','intent','nonce','guest','origin_descriptor','evidence','old_uid','new_uid','gid'}
            require(type(event) is dict and set(event)==fields and event['action']=='IDENTITY_RESUME'
                and event['nonce']==match.group(1) and event['intent']==digest(canonical(value))
                and all(event[k]==r[k] for k in ('transaction','guest','origin_descriptor','evidence','old_uid','new_uid','gid')),'IDENTITY')
        return value

    def identity_recovery_mode(self,python,transaction):
        import pwd
        record=self.identity_intent();begin=record['request']
        require(begin['transaction']==transaction and not (self.root/'identity-complete.json').exists(),'LIFECYCLE')
        self.verify(begin['origin'],python)  # Incomplete cross-boot recovery is never automatic.
        uid=pwd.getpwnam('evote_voting').pw_uid
        require(uid in {begin['old_uid'],begin['new_uid']},'IDENTITY')
        return 'before' if uid==begin['old_uid'] else 'after'

    def identity_resume_request(self,python,transaction):
        record=self.identity_intent();begin=record['request']
        require(begin['transaction']==transaction and not (self.root/'identity-host.json').exists()
            and not (self.root/'identity-complete.json').exists(),'LIFECYCLE')
        active,_=self.active();require(active==begin['origin'],'IDENTITY')
        require(digest(private_read(self.path(active)/'ready.json'))==begin['origin_descriptor'],'IDENTITY')
        _,_,runtime=self.verify(active,python);require(runtime['approval']==begin['guest'],'IDENTITY')
        quiescent(runtime);boundary=self.boundary(active,python,live=False)
        evidence=identity_evidence(runtime,boundary,begin['new_uid'],begin['old_uid'],begin['review'],self.root)
        evidence_contract(evidence,runtime)
        require(canonical(evidence)==canonical(record['evidence']) and self.boundary(active,python,live=False)==boundary,'IDENTITY')
        return dict(action='IDENTITY_RESUME',transaction=transaction,intent=digest(canonical(record)),nonce=uuid4().hex,
            **{key:begin[key] for key in ('guest','origin_descriptor','evidence','old_uid','new_uid','gid')})

    def identity_resume(self,python,request,confirmation):
        expected=self.identity_resume_request(python,request['transaction']);expected['nonce']=request['nonce']
        require(type(request['nonce']) is str and re.fullmatch('[0-9a-f]{32}',request['nonce'])
            and canonical(expected)==canonical(request),'IDENTITY')
        self.authorize(request,confirmation)
        self.write(self.root/('identity-resume-'+request['nonce']+'.json'),canonical(request))

    def identity_origin(self,name):
        for _ in range(32):
            d=self.check(name)
            if d.get('identity') is not None:return name
            next_name=d['derived_from'] or d['parent']
            if next_name is None:return None
            name=next_name
        require(False,'LIFECYCLE')

    def identity_begin_request(self,python,new_uid,review_path):
        require(not any(p.name.startswith('identity-') for p in self.root.iterdir()),'LIFECYCLE')
        require(not (self.registry/'identity-owner.json').exists() and not (self.registry/'identity-owner.json').is_symlink(),'LIFECYCLE')
        active,_=self.active(); d,plan,runtime=self.verify(active,python)
        require(d['release']['revision']=='489af915698a0a2bd82c29ce836cd6f76ef383c6'
            and d['parent'] is None and self.identity_origin(active) is None,'LIFECYCLE')
        # No already prepared source child, incomplete staging directory or
        # hidden second lineage may be silently superseded by identity work.
        for p in self.root.iterdir():
            if re.fullmatch('[0-9a-f]{32}',p.name):
                other=self.check(p.name)
                require(other['release']==d['release'] and other['parent'] is None and other.get('identity') is None,'LIFECYCLE')
        quiescent(runtime); boundary=self.boundary(active,python,live=False)
        old_uid,gid=runtime['accounts']['voting']
        require(type(new_uid) is int and new_uid!=old_uid,'IDENTITY')
        evidence=identity_evidence(runtime,boundary,new_uid,old_uid,review_path,self.root)
        evidence_contract(evidence,runtime)
        require(self.boundary(active,python,live=False)==boundary,'IDENTITY')
        transaction=uuid4().hex; generation=uuid4().hex
        candidate=json.loads(canonical(runtime)); candidate['accounts']['voting']=[new_uid,gid]
        candidate['custody_directory']=str((self.root/generation)/('evote-local-'+plan['identifiers']['profile'].replace('-','')))
        identity_only(runtime,candidate,candidate['custody_directory'],old_uid,new_uid,gid)
        request=self.request('IDENTITY_BEGIN',plan,plan,d['release'],candidate)
        request.update(transaction=transaction,generation=generation,origin=active,origin_descriptor=digest(private_read(self.path(active)/'ready.json')),
            old_contract=digest(canonical(runtime)),old_uid=old_uid,new_uid=new_uid,gid=gid,
            evidence=digest(canonical(evidence)),review=str(Path(review_path)),procedure=evidence['procedure'])
        return request,evidence

    def identity_begin(self,python,request,evidence,confirmation):
        # IDs are reserved in the request; independently recompute all evidence.
        require(type(request.get('transaction')) is str and re.fullmatch('[0-9a-f]{32}',request['transaction'])
            and type(request.get('generation')) is str and re.fullmatch('[0-9a-f]{32}',request['generation']),'CONFIG')
        require(request['generation']!=request['origin'] and not (self.root/request['generation']).exists()
            and not (self.root/request['generation']).is_symlink(),'LIFECYCLE')
        expected,observed=self.identity_begin_request(python,request['new_uid'],request['review'])
        expected['transaction']=request['transaction'];expected['generation']=request['generation']
        origin=(self.root/request['generation'])/('evote-local-'+request['profile'].replace('-',''))
        _,_,runtime=self.verify(request['origin'],python)
        candidate=json.loads(canonical(runtime));candidate['accounts']['voting']=[request['new_uid'],request['gid']];candidate['custody_directory']=str(origin)
        expected['contract']=digest(canonical(candidate))
        require(canonical(expected)==canonical(request) and canonical(observed)==canonical(evidence),'IDENTITY')
        self.authorize(request,confirmation)
        record=dict(request=request,evidence=evidence,generation=request['generation'])
        # Registry-scoped reservation prevents another --store argument from
        # hiding a pending barrier. A failure between these writes is HOLD;
        # the operator has not received permission to mutate NSS yet.
        self.write(self.registry/'identity-owner.json',canonical(dict(store=str(self.root),transaction=request['transaction'],
            intent=digest(canonical(record)),profile=request['profile'])))
        self.write(self.root/'identity-intent.json',canonical(record))
        return request['transaction']

    def identity_commit_request(self,python,transaction):
        require(not (self.root/'identity-complete.json').exists(),'LIFECYCLE')
        record=self.identity_intent();begin=record['request']
        require(begin['action']=='IDENTITY_BEGIN' and begin['transaction']==transaction and record['generation']==begin['generation'],'IDENTITY')
        active,descriptor=self.active()
        require(active in {begin['origin'],begin['generation']},'IDENTITY')
        require(digest(private_read(self.path(begin['origin'])/'ready.json'))==begin['origin_descriptor'],'IDENTITY')
        d,plan,runtime=self.verify(begin['origin'],python)
        require(runtime['approval']==begin['guest'],'IDENTITY')  # verify also refuses changed live boot
        candidate=json.loads(canonical(runtime));candidate['accounts']['voting']=[begin['new_uid'],begin['gid']]
        candidate['custody_directory']=str((self.root/begin['generation'])/('evote-local-'+plan['identifiers']['profile'].replace('-','')))
        quiescent(runtime);quiescent(candidate)
        boundary=self.boundary(begin['origin'],python,live=False)
        observed=identity_evidence(candidate,boundary,begin['new_uid'],begin['old_uid'],begin['review'],self.root)
        evidence_contract(observed,candidate)
        before=json.loads(canonical(record['evidence']));expected=json.loads(canonical(before))
        expected['accounts']['voting'][0]=begin['new_uid']
        rows=expected['passwd'];row=next(v for v in rows if v[0]=='evote_voting');row[2]=str(begin['new_uid'])
        require(canonical(expected)==canonical(observed),'IDENTITY')
        backup=read(Path('/etc/passwd-'),1000000).decode().splitlines()
        require(backup==[':'.join(row) for row in before['passwd']],'IDENTITY')
        require(nss_file_metadata(Path('/etc/passwd-'))==before['passwd_meta'],'IDENTITY')
        require(self.boundary(begin['origin'],python,live=False)==boundary,'IDENTITY')
        request=self.request('IDENTITY_COMMIT',plan,plan,d['release'],candidate)
        request.update(transaction=transaction,intent=digest(canonical(record)),origin=begin['origin'],generation=begin['generation'],
            origin_descriptor=begin['origin_descriptor'],evidence=digest(canonical(observed)),new_uid=begin['new_uid'],old_uid=begin['old_uid'],gid=begin['gid'])
        return request,observed

    def identity_commit(self,python,request,evidence,confirmation):
        expected,observed=self.identity_commit_request(python,request['transaction'])
        require(canonical(request)==canonical(expected) and canonical(evidence)==canonical(observed),'IDENTITY')
        self.authorize(request,confirmation)
        host=dict(request=request,evidence=evidence)
        target=self.root/'identity-host.json'
        if target.exists():require(private_read(target)==canonical(host),'IDENTITY')
        else:self.write(target,canonical(host))
        record=self.identity_intent();begin=record['request'];name=begin['generation']
        path=self.root/name;origin=self.path(begin['origin']);d=self.check(begin['origin'])
        if not path.exists():
            self.new(name);plan_raw=private_read(origin/'evote-local-demo-plan.json');plan=plan_json(plan_raw)
            leaf=path/('evote-local-'+plan['identifiers']['profile'].replace('-',''));os.mkdir(leaf,0o700)
            base=private_read(origin/'evote-local-runtime.json');runtime=strict_json(base)
            runtime['accounts']['voting']=[begin['new_uid'],begin['gid']];runtime['custody_directory']=str(leaf)
            proof=dict(origin=begin['origin'],transaction=begin['transaction'],intent=digest(canonical(record)),host=digest(canonical(host)))
            values={key:private_read(origin/key) for key in ('original-plan.json','original-runtime.json','evote-local-demo-plan.json')}
            values.update({'base-runtime.json':base,'evote-local-runtime.json':canonical(runtime),
                'custody.enc':private_read(Path(strict_json(base)['custody_directory'])/'custody.enc'),'identity-proof.json':canonical(proof)})
            for key,raw in values.items():self.write(leaf/key if key=='custody.enc' else path/key,raw)
            descriptor=dict(schema=2,identity=proof,release=d['release'],plan_digest=fingerprint(plan),profile=plan['identifiers']['profile'],
                files={k:digest(v) for k,v in values.items()},parent=None,authorization=request,derived_from=None,boot=None)
            self.write(path/'ready.json',canonical(descriptor))
        self.verify(name,python)
        current,_=self.active();require(current in {begin['origin'],name},'IDENTITY')
        if current!=name:self.select(name)
        audit=canonical(dict(event='IDENTITY_COMMITTED',transaction=begin['transaction'],generation=name,descriptor=digest(private_read(path/'ready.json'))))
        if (self.root/'identity-audit.json').exists():require(private_read(self.root/'identity-audit.json')==audit,'IDENTITY')
        else:self.write(self.root/'identity-audit.json',audit)
        self.write(self.root/'identity-complete.json',canonical(dict(intent=digest(canonical(record)),generation=name,
            descriptor=digest(private_read(path/'ready.json')),audit=digest(audit))))
        return name

    def check_identity_generation(self,name,d,seen):
        require(d['parent'] is None and d['derived_from'] is None and d['boot'] is None,'IDENTITY')
        proof=d['identity'];require(type(proof) is dict and set(proof)=={'origin','transaction','intent','host'},'CONFIG')
        origin=self.check(proof['origin'],seen);require(origin['parent'] is None and origin['release']==d['release']
            and origin['release']['revision']=='489af915698a0a2bd82c29ce836cd6f76ef383c6','IDENTITY')
        require(self.identity_origin(proof['origin']) is None,'IDENTITY')
        record=self.identity_intent();host=strict_json(private_read(self.root/'identity-host.json'))
        require(type(record) is dict and set(record)=={'request','evidence','generation'}
            and type(host) is dict and set(host)=={'request','evidence'},'CONFIG')
        require(proof['intent']==digest(canonical(record)) and proof['host']==digest(canonical(host)),'IDENTITY')
        begin=record['request'];auth=host['request']
        common={'action','old_plan','new_plan','profile','release','contract','guest'}
        require(set(begin)==common|{'transaction','generation','origin','origin_descriptor','old_contract','old_uid','new_uid','gid','evidence','review','procedure'}
            and set(auth)==common|{'transaction','intent','origin','generation','origin_descriptor','evidence','new_uid','old_uid','gid'},'CONFIG')
        require(begin['action']=='IDENTITY_BEGIN' and auth['action']=='IDENTITY_COMMIT' and auth==d['authorization']
            and begin['transaction']==proof['transaction']==auth['transaction'] and name==begin['generation']==auth['generation']
            and proof['origin']==begin['origin']==auth['origin'] and auth['intent']==proof['intent'],'APPROVAL_REQUIRED')
        path=self.path(name);base_path=self.path(proof['origin'])
        require(set(d['files'])=={'original-plan.json','original-runtime.json','base-runtime.json','evote-local-demo-plan.json','evote-local-runtime.json','custody.enc','identity-proof.json'},'CONFIG')
        plan=plan_json(private_read(path/'evote-local-demo-plan.json'));leaf=path/('evote-local-'+plan['identifiers']['profile'].replace('-',''))
        for key,value in d['files'].items():require(digest(private_read(leaf/key if key=='custody.enc' else path/key))==value,'IDENTITY')
        require(strict_json(private_read(path/'identity-proof.json'))==proof and d['plan_digest']==fingerprint(plan)
            and d['profile']==plan['identifiers']['profile'],'IDENTITY')
        for key in ('original-plan.json','original-runtime.json','evote-local-demo-plan.json','custody.enc'):
            require(d['files'][key]==origin['files'][key],'IDENTITY')
        require(d['files']['base-runtime.json']==origin['files']['evote-local-runtime.json'],'IDENTITY')
        base=strict_json(private_read(path/'base-runtime.json'));runtime=strict_json(private_read(path/'evote-local-runtime.json'))
        identity_only(base,runtime,leaf,begin['old_uid'],begin['new_uid'],begin['gid'])
        evidence_contract(record['evidence'],base);evidence_contract(host['evidence'],runtime)
        require(begin['origin_descriptor']==auth['origin_descriptor']==digest(private_read(base_path/'ready.json'))
            and begin['old_contract']==digest(canonical(base)) and begin['guest']==base['approval']
            and begin['old_plan']==begin['new_plan']==auth['old_plan']==auth['new_plan']==d['plan_digest']
            and begin['profile']==auth['profile']==d['profile']
            and begin['release']==auth['release']==digest(canonical(d['release']))
            and begin['contract']==auth['contract']
            and all(begin[k]==auth[k] for k in ('old_uid','new_uid','gid'))
            and begin['evidence']==digest(canonical(record['evidence']))
            and auth['evidence']==digest(canonical(host['evidence'])),'IDENTITY')
        expected=json.loads(canonical(record['evidence']));expected['accounts']['voting'][0]=begin['new_uid']
        next(row for row in expected['passwd'] if row[0]=='evote_voting')[2]=str(begin['new_uid'])
        require(canonical(expected)==canonical(host['evidence']),'IDENTITY')
        require(runtime['registry_directory']==str(self.registry) and auth['contract']==digest(canonical(runtime))
            and auth['guest']==runtime['approval'] and auth['old_plan']==auth['new_plan']==d['plan_digest'],'IDENTITY')
        return d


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
