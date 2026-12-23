"""Explicit root-only generation coordinator. Never run automatically on startup."""
import sys
if __name__ == '__main__' and (not sys.flags.isolated or not sys.dont_write_bytecode):
    # Before even stdlib path-based imports: no project/script-dir shadowing.
    sys.stderr.write('REFUSED transition\n')
    raise SystemExit(2)
from pathlib import Path
import getpass
import os
import stat
import hashlib
import json
import argparse

ROOT=Path(__file__).resolve().parents[1]

def clean_source(root):
    """Stdlib-only PRE-IMPORT boundary; never delete original cache artifacts.

    Dependencies/interpreter/stdlib remain separately trusted. Project caches,
    including sourceless bytecode and caches under dist, are not executable input.
    """
    root=Path(root)
    if os.name != 'posix' or os.geteuid() != 0 or not root.is_absolute(): raise RuntimeError('source')
    for path in (root,*root.parents):
        value=path.lstat()
        if path.is_symlink() or value.st_uid != 0 or value.st_mode & 0o022: raise RuntimeError('source')
    inventory={}
    for folder,names,files in os.walk(root,followlinks=False):
        names[:]=[name for name in names if name not in {'.git','node_modules','.venv','.pytest_cache'}]
        if '__pycache__' in names: raise RuntimeError('source')
        for name in names+files:
            path=Path(folder)/name; value=path.lstat()
            if path.is_symlink() or value.st_uid != 0 or value.st_mode & 0o022: raise RuntimeError('source')
            if path.suffix.lower() in {'.pyc','.pyo'}: raise RuntimeError('source')
            if name in files and (not stat.S_ISREG(value.st_mode) or value.st_nlink != 1): raise RuntimeError('source')
            if name in files:
                if value.st_size > 2_000_000: raise RuntimeError('source')
                raw=path.read_bytes(); after=path.stat()
                if any(getattr(value,key) != getattr(after,key) for key in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')): raise RuntimeError('source')
                inventory[path.relative_to(root).as_posix()]=hashlib.sha256(raw).hexdigest()
                if len(inventory) > 10000: raise RuntimeError('source')
    return inventory


def inventory_digest(inventory):
    return hashlib.sha256(json.dumps(inventory,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()).hexdigest()

ORIGINAL='489af915698a0a2bd82c29ce836cd6f76ef383c6'
ORIGINAL_PLAN='4788d8aa371f8aec8764a2e1bb373cc61150e6ed9edb3fd491405ddab7399978'


def tool_digest():
    # Out-of-band reviewer supplies this value. It is not embedded in source.
    names=('deployment/local_demo_policy.py','deployment/local_runtime_custody.py',
        'deployment/local_runtime_transition.py','scripts/local_demo_transition.py')
    values={name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in names}
    return hashlib.sha256(json.dumps(values,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()).hexdigest()


def main(argv=None):
    try:
        # The entry script is read as source by Python; no project imports above.
        # -B alone is insufficient: reject caches before importing any project code.
        inventory=clean_source(ROOT)
        class QuietBootstrap(argparse.ArgumentParser):
            def error(self,message): raise RuntimeError('bootstrap')
        parser=QuietBootstrap(add_help=False,allow_abbrev=False)
        parser.add_argument('--tool-digest',required=True)
        parser.add_argument('--coordinator-digest',required=True)
        options,_=parser.parse_known_args(sys.argv[1:] if argv is None else argv)
        if options.tool_digest != tool_digest() or options.coordinator_digest != inventory_digest(inventory):
            raise RuntimeError('bootstrap')
        sys.dont_write_bytecode=True
        sys.path.insert(0,str(ROOT))
        return application(argv)
    except BaseException:
        print('REFUSED transition',file=sys.stderr); return 2


def application(argv=None):
    from pydantic import SecretStr
    from deployment.local_demo_policy import canonical, require, safe_environment, fingerprint
    from deployment.local_runtime_processes import verify_binary
    from deployment.local_runtime_transition import Generations, digest, identity, read, plan_json
    from backend.crypto.credential_protocol import strict_json
    from scripts.local_demo_preflight import PublicArgumentParser
    parser=PublicArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('enroll','enroll-stale','reapprove-boot','prepare','activate','rollback','recover','run','manifest',
        'start-containers','stop-containers','identity','identity-recover'))
    parser.add_argument('--store',type=Path)
    parser.add_argument('--registry',type=Path)
    parser.add_argument('--python',required=True,type=Path)
    parser.add_argument('--python-digest',required=True)
    parser.add_argument('--tool-digest',required=True)
    parser.add_argument('--coordinator-digest',required=True)
    parser.add_argument('--release',type=Path)
    parser.add_argument('--release-digest')
    parser.add_argument('--source',type=Path)
    parser.add_argument('--revision')
    parser.add_argument('--old-plan',type=Path)
    parser.add_argument('--old-runtime',type=Path)
    parser.add_argument('--generation')
    parser.add_argument('--new-uid',type=int)
    parser.add_argument('--identity-review',type=Path)
    parser.add_argument('--transaction')
    manager=None
    try:
        args=parser.parse_args(argv); safe_environment()
        require(os.name == 'posix' and os.geteuid() == 0,'ENVIRONMENT')
        require(args.tool_digest == tool_digest(),'SOURCE')
        python=verify_binary(args.python,args.python_digest)
        require(Path(sys.executable) == python,'SOURCE')
        if args.action == 'manifest':
            require(args.source is not None and args.revision is not None,'CONFIG')
            print(canonical(identity(args.source,args.revision)).decode()); return 0
        require(args.store is not None and args.registry is not None,'CONFIG')
        release=None
        if args.action in {'enroll','enroll-stale','prepare'}:
            require(args.release is not None and args.release_digest is not None,'CONFIG')
            release=strict_json(read(args.release))
            require(digest(canonical(release)) == args.release_digest,'SOURCE')
        manager=Generations(args.store,args.registry)
        lifecycle=args.action in {'run','start-containers','stop-containers'}
        identity_action=args.action in {'identity','identity-recover'}
        with manager.locked(controller=not lifecycle,identity_transaction=identity_action) as gate_fd:
            if lifecycle: return manager.launch(python,gate_fd,args.action)
            if args.action == 'recover':
                print('RECONCILED generation='+manager.recover(python)); return 0
            require(sys.stdin.isatty(),'APPROVAL_REQUIRED')
            if identity_action:
                if args.action=='identity':
                    require(args.new_uid is not None and args.identity_review is not None,'CONFIG')
                    request,evidence=manager.identity_begin_request(python,args.new_uid,args.identity_review)
                    print('REVIEW '+canonical(request).decode(),flush=True)
                    transaction=manager.identity_begin(python,request,evidence,input('Type IDENTITY_BEGIN '+digest(canonical(request))+': '))
                    # A separately authorized operator uses a second console.
                    # No NSS tool, shell command or ownership repair is executed.
                    input('Barrier durable; retain this console and locks. Complete only the independently authorized UID procedure, then press Enter: ')
                else:
                    require(args.transaction is not None,'CONFIG');transaction=args.transaction
                    if manager.identity_recovery_mode(python,transaction)=='before':
                        request=manager.identity_resume_request(python,transaction)
                        print('REVIEW '+canonical(request).decode(),flush=True)
                        manager.identity_resume(python,request,input('Type IDENTITY_RESUME '+digest(canonical(request))+': '))
                        input('Barrier retained and locks held. Complete only the independently authorized UID procedure, then press Enter: ')
                request,evidence=manager.identity_commit_request(python,transaction)
                print('REVIEW '+canonical(request).decode(),flush=True)
                name=manager.identity_commit(python,request,evidence,input('Type IDENTITY_COMMIT '+digest(canonical(request))+': '))
                print('COMPLETE generation='+name);return 0
            host_review=None
            if args.action in {'enroll-stale','reapprove-boot'}:
                host_review=input('Type current independently reviewed host acknowledgement: ')
            if args.action == 'reapprove-boot':
                request=manager.boot_request(python,target=args.generation,host_review=host_review)
                print('REVIEW '+canonical(request).decode(),flush=True)
                confirmation=input('Type REAPPROVE_BOOT '+digest(canonical(request))+': ')
                name=manager.reapprove_boot(python,request,confirmation)
                print('COMPLETE generation='+name); return 0
            if args.action in {'enroll','enroll-stale'}:
                require(args.old_plan is not None and args.old_runtime is not None,'CONFIG')
                require(release['revision'] == ORIGINAL and
                    fingerprint(plan_json(read(args.old_plan,32768))) == ORIGINAL_PLAN,'IDENTITY')
            action=args.action.upper().replace('-','_')
            request=manager.describe(action,python,release=release,
                plan_path=args.old_plan,runtime_path=args.old_runtime,name=args.generation,host_review=host_review)
            print('REVIEW '+canonical(request).decode(),flush=True)
            expected=action+' '+digest(canonical(request))
            confirmation=input('Type '+expected+': ')
            manager.authorize(request,confirmation)
            password=SecretStr(getpass.getpass('Custody passphrase (local operator only): '))
            if args.action in {'enroll','enroll-stale'}:
                name=manager.enroll(release,args.old_plan,args.old_runtime,python,password,confirmation,
                    stale=args.action == 'enroll-stale',host_review=host_review)
            elif args.action == 'prepare': name=manager.prepare(release,python,password,confirmation)
            else:
                manager.switch(args.generation,python,password,confirmation,rollback=args.action == 'rollback')
                name=args.generation
            print('COMPLETE generation='+name); return 0
    except BaseException:
        print('REFUSED transition',file=sys.stderr); return 2
    finally:
        if manager is not None: manager.close()


if __name__ == '__main__': raise SystemExit(main())
