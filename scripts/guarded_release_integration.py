"""Hosted validation only: existing guarded election + retained-state maintenance.

No selectable database/VM target. Guest approval alone is a synthetic adapter;
source/crypto/filesystem/resource/SQL/ACL checks are real. Not VM evidence.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tarfile
import tempfile
import pwd
import xml.etree.ElementTree as ET
from unittest.mock import patch
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from pydantic import SecretStr
from psycopg import sql
from deployment.local_demo_policy import canonical, fingerprint, require, ROLE_DATABASE, SERVICES
from deployment.local_runtime_custody import seal,unseal,Custody
from deployment.local_runtime_apps import key_ids
from deployment.local_runtime_database import connection_factory
from deployment import local_runtime_transition as transition
from scripts import guarded_full_election_e2e as gate
from deployment.local_demo_policy import new_plan

OLD='489af915698a0a2bd82c29ce836cd6f76ef383c6'


def linux_tests(node,signer):
    # Public-only duplicate with traversable ancestors for the unused numeric
    # frontend test UIDs. No private packages/evidence/custody copied here.
    closure=gate.ExecutionClosure(new_plan(),signer,validation_assets=assets(node))
    try:
        public=Path(tempfile.mkdtemp(prefix='evote-public-validation-',dir='/var/lib')); public.chmod(0o755)
        subprocess.run(['/usr/bin/cp','-a',str(closure.root)+'/.',str(public)],check=True)
        environment=dict(os.environ,EVOTE_TRANSITION_OLD_SOURCE=str(public/'historical'),
            EVOTE_TRANSITION_NEW_SOURCE=str(public/'source'),EVOTE_FRONTEND_LINUX_NODE=str(public/'node'),
            EVOTE_TRANSITION_NATIVE_SIGNER=str(public/'signer'))
        result=public/'linux-results.xml'
        subprocess.run([str(public/'python/bin/python3'),'-I','-B','-m','pytest',
            'tests/test_local_runtime_transition.py','tests/test_runtime_review_corrections.py',
            'tests/test_guarded_frontend_startup.py','tests/test_release_compatibility.py',
            '-q','--tb=short','--junitxml='+str(result)],cwd=public/'source',env=environment,check=True)
        require(not ET.parse(result).findall('.//skipped'),'LIFECYCLE')
        print('PASS guarded_release checkpoint=linux_opt_in_zero_skips',flush=True)
        # Public synthetic export retained for runner disposal, no recursive
        # root cleanup or uploaded artifacts/private diagnostics.
    finally: closure.close()


def historical_tree(destination):
    raw=subprocess.run(['git','-c','safe.directory='+str(ROOT),'archive',OLD],cwd=ROOT,capture_output=True,check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for member in archive:
            name=Path(member.name)
            require(not name.is_absolute() and '..' not in name.parts and (member.isdir() or member.isfile()),'SOURCE')
            path=destination/name
            if member.isdir(): path.mkdir(parents=True,exist_ok=True)
            else:
                require(member.size <= 2_000_000,'SOURCE'); path.parent.mkdir(parents=True,exist_ok=True)
                with path.open('xb') as output: output.write(archive.extractfile(member).read())


def assets(node):
    def stage(closure):
        tracked=subprocess.run(['git','-c','safe.directory='+str(ROOT),'ls-files','-z'],cwd=ROOT,capture_output=True,check=True).stdout.decode().split('\0')
        for name in filter(None,tracked):
            require(not Path(name).is_absolute() and '..' not in Path(name).parts,'SOURCE')
            target=closure.root/'source'/name
            if target not in closure.records: closure.copy(ROOT/name,target)
        with tempfile.TemporaryDirectory(prefix='old-source-',dir=closure.parent.path) as temp:
            historical_tree(Path(temp))
            closure.tree(Path(temp),closure.root/'historical',exclude=set())
        closure.copy(node,closure.root/'node',executable=True)
        closure.tree(closure.root/'site',closure.root/'python/lib/python3.11/site-packages',exclude={'__pycache__'})
        for root in ('source','historical'):
            closure.tree(ROOT/'frontend/node_modules',closure.root/root/'frontend/node_modules',exclude={'.bin','.vite','__pycache__'})
    return stage


def snapshot(setup,kind):
    """Hash ALL application tables and ACL/role metadata; never emit row contents."""
    observations=[]
    with setup(kind)() as conn:
        conn.rollback()
        conn.execute('SET TRANSACTION READ ONLY')
        conn.execute('SET LOCAL ROLE '+kind+'_owner')
        tables=conn.execute("SELECT n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='r' AND n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' ORDER BY 1,2").fetchall()
        for schema,table in tables:
            rows=conn.execute(sql.SQL('SELECT to_jsonb(t)::text FROM {}.{} t ORDER BY to_jsonb(t)::text').format(sql.Identifier(schema),sql.Identifier(table))).fetchall()
            observations.append((schema,table,rows))
        for query in (
            "SELECT oid,rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls FROM pg_roles ORDER BY oid",
            "SELECT roleid,member,grantor,admin_option,inherit_option,set_option FROM pg_auth_members ORDER BY roleid,member,grantor",
            "SELECT oid,datname,datdba,datacl::text,shobj_description(oid,'pg_database') FROM pg_database ORDER BY oid",
            "SELECT nspname,nspowner,nspacl::text FROM pg_namespace ORDER BY nspname",
            "SELECT c.oid,c.relowner,c.relacl::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' ORDER BY c.oid",
            "SELECT p.oid,p.proowner,p.proacl::text,p.proconfig FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname NOT LIKE 'pg_%' ORDER BY p.oid"):
            observations.append(conn.execute(query).fetchall())
    return hashlib.sha256(repr(observations).encode()).digest()


class Continuity:
    def __init__(self): self.phases=[]; self.diagnostics=gate.MaintenanceDiagnostics()

    def __call__(self,phase,**c):
        require(phase in {'OPEN','CLOSED','TALLIED','PUBLISHED'},'CONFIG')
        plan,apps,transport=c['plan'],c['apps'],c['transport']
        launches,ports=dict(apps.launches),dict(apps.listen_ports)
        with self.diagnostics.operation(phase,'application_shutdown'):
            apps.close()
            receipt=apps.transition_receipt
            from scripts.guarded_election_services import transition_resume
            launches=transition_resume(launches,receipt,phase)
        before={kind:self.diagnostics.call(phase,'snapshot_'+kind,snapshot,c['setup'],kind) for kind in ('ra','voting')}
        with self.diagnostics.operation(phase,'endpoints'):
            endpoints={kind:canonical(vars(transport._collect(kind))) for kind in ('ra','voting')}
        with self.diagnostics.operation(phase,'evidence'):
            artifacts={str(p):p.read_bytes() for directory in (c['evidence'],c['mirror']) for p in directory.iterdir()}
        with self.diagnostics.operation(phase,'relay_shutdown'):
            for kind in ('voting','ra'): transport.stop_one(kind)
        with self.diagnostics.operation(phase,'fixtures'):
            private=c['directory']/('maintenance-'+phase); private.mkdir(mode=0o700)
        with self.diagnostics.operation(phase,'registry'):
            registry=private/'registry'; registry.mkdir(mode=0o700)
        with self.diagnostics.operation(phase,'generations'):
            store=private/'generations'; store.mkdir(mode=0o700)
        closure=c['closure']; python=closure.root/'python/bin/python3'
        with self.diagnostics.operation(phase,'historical_identity'):
            old=transition.identity(closure.root/'historical',OLD)
        with self.diagnostics.operation(phase,'candidate_identity'):
            new=transition.identity(closure.root/'source',os.environ['GITHUB_SHA'])
        with self.diagnostics.operation(phase,'historical_plan'):
            old_plan=transition.probe(old,python,'build',identifiers=plan['identifiers'])
        with self.diagnostics.operation(phase,'fixtures'):
            review=private/'review'; review.mkdir(mode=0o700)
        with self.diagnostics.operation(phase,'historical_plan'):
            old_path=review/'evote-local-demo-plan.json'; old_path.write_bytes(canonical(old_plan)); old_path.chmod(0o600)
        with self.diagnostics.operation(phase,'runtime_contract'):
            runtime=dict(approval=dict(plan_digest=fingerprint(old_plan),machine_id='a'*32,product_uuid=str(uuid4()),boot_id=str(uuid4()),
                host_review='APPROVED dedicated VM; no shares; no host DB forwarding; dedicated pinned SSH'),
                containers=dict(transport.ids),accounts={name:[pwd.getpwnam('evote_'+name).pw_uid,pwd.getpwnam('evote_'+name).pw_gid] for name in SERVICES},
                relay_accounts={kind:[pwd.getpwnam('evote_relay_'+kind).pw_uid,pwd.getpwnam('evote_relay_'+kind).pw_gid] for kind in ('ra','voting')},custody_directory=str(private/('evote-local-'+plan['identifiers']['profile'].replace('-',''))),
                registry_directory=str(registry),tally_evidence=str(c['evidence']),publisher_evidence=str(c['mirror']),
                python=str(python),python_digest=transition.digest(python.read_bytes()),node=str(closure.root/'node'),node_digest=transition.digest((closure.root/'node').read_bytes()),
                signer=str(closure.root/'signer'),signer_digest=transition.digest((closure.root/'signer').read_bytes()))
        with self.diagnostics.operation(phase,'runtime_contract'):
            runtime_path=review/'evote-local-runtime.json'; runtime_path.write_bytes(canonical(runtime)); runtime_path.chmod(0o600)
        with self.diagnostics.operation(phase,'custody'):
            payload=json.loads(json.dumps(c['payload'])); payload['setup']=dict(c['custody_setup'])
        with self.diagnostics.operation(phase,'custody'):
            for role in ('ra_migrator_login','voting_migrator_login','ra_service_login'):
                payload['setup'][role]=c['passwords'][role].get_secret_value()
        with self.diagnostics.operation(phase,'custody'):
            password=SecretStr(secrets.token_urlsafe(48))
        with self.diagnostics.operation(phase,'custody'):
            vault=Path(runtime['custody_directory']); vault.mkdir(mode=0o700)
        with self.diagnostics.operation(phase,'custody'):
            cipher=seal(old_plan,payload,password); (vault/'custody.enc').write_bytes(cipher); (vault/'custody.enc').chmod(0o600)
        with self.diagnostics.operation(phase,'registry'):
            public=Custody.public_inventory(payload); ids=key_ids(plan)
        with self.diagnostics.operation(phase,'registry'):
            for name,value in {'public-key-fingerprints.json':public,'public-trust.json':dict(authority=public['manifest_signing']['pin'],
                evidence=public['evidence_signing']['pin'],evidence_key_id=ids['evidence'],publication=public['publication_signing']['pin'],publication_key_id=ids['publication'])}.items():
                p=registry/name; p.write_bytes(canonical(value)); p.chmod(0o600)
        with self.diagnostics.operation(phase,'generations'):
            manager=transition.Generations(store,registry)
        boot=[runtime['approval']['boot_id']]
        def guest(release,py,p,r): require(json.loads(Path(r).read_bytes())['approval']['boot_id']==boot[0],'IDENTITY')
        def observe(release,py,p,r):
            result=dict(json.loads(Path(r).read_bytes())['approval']); result['boot_id']=boot[0]; return result
        try:
            # Only the live-VM collector is synthetic. No source/quiescence/SQL/
            # resource/crypto/authorization/ownership check is bypassed.
            with self.diagnostics.operation(phase,'generations'), patch.object(transition,'guest_check',guest),patch.object(transition,'observe_boot',observe),manager.locked():
                def approval(action,**args):
                    with self.diagnostics.operation(phase,'authorization_description'):
                        request=manager.describe(action,python,**args)
                    with self.diagnostics.operation(phase,'authorization_construction'):
                        return action+' '+transition.digest(canonical(request))
                confirmation=approval('ENROLL',release=old,plan_path=old_path,runtime_path=runtime_path)
                with self.diagnostics.operation(phase,'enrollment'):
                    enrolled=manager.enroll(old,old_path,runtime_path,python,password,confirmation)
                with self.diagnostics.operation(phase,'preparation'):
                    prepared=manager.prepare(new,python,password,approval('PREPARE',release=new))
                with self.diagnostics.operation(phase,'activation'):
                    manager.switch(prepared,python,password,approval('ACTIVATE',name=prepared))
                boot[0]=str(uuid4())
                with self.diagnostics.operation(phase,'boot_reapproval'):
                    request=manager.boot_request(python,host_review=runtime['approval']['host_review'])
                with self.diagnostics.operation(phase,'boot_reapproval'):
                    manager.reapprove_boot(python,request,'REAPPROVE_BOOT '+transition.digest(canonical(request)))
                with self.diagnostics.operation(phase,'rollback_target'):
                    request=manager.boot_request(python,target=enrolled,host_review=runtime['approval']['host_review'])
                with self.diagnostics.operation(phase,'rollback_target'):
                    target=manager.reapprove_boot(python,request,'REAPPROVE_BOOT '+transition.digest(canonical(request)))
                with self.diagnostics.operation(phase,'rollback'):
                    manager.switch(target,python,password,approval('ROLLBACK',name=target),rollback=True)
                with self.diagnostics.operation(phase,'restored_custody'):
                    selected=manager.path(manager.active()[0]); restored=unseal(old_plan,transition.private_read(selected/vault.name/'custody.enc'),password)
                with self.diagnostics.operation(phase,'restored_custody'):
                    require(canonical(restored)==canonical(payload) and key_ids(old_plan)==key_ids(plan),'IDENTITY')
        finally: self.diagnostics.call(phase,'manager_cleanup',manager.close)
        with self.diagnostics.operation(phase,'relay_restart'):
            for kind in ('ra','voting'): transport.start_one(kind)
        with self.diagnostics.operation(phase,'sql_resource_compare'):
            for kind in ('ra','voting'):
                require(snapshot(c['setup'],kind)==before[kind] and canonical(vars(transport._collect(kind)))==endpoints[kind],'IDENTITY')
        with self.diagnostics.operation(phase,'evidence_compare'):
            after={str(p):p.read_bytes() for directory in (c['evidence'],c['mirror']) for p in directory.iterdir()}
        with self.diagnostics.operation(phase,'evidence_compare'):
            require(after==artifacts,'IDENTITY')
        with self.diagnostics.operation(phase,'credentials'):
            for service,spec in SERVICES.items():
                with self.diagnostics.operation(phase,'custody'):
                    for role in spec['roles']:
                        kind=ROLE_DATABASE[role]
                        factory=connection_factory(plan,service,role,SecretStr(restored['passwords'][role]),boundary=lambda kind=kind:transport.verify(kind))
                        with factory(): pass
        with self.diagnostics.operation(phase,'application_reinitialize'):
            apps.__init__(plan,transport,closure,c['directory']/('restarted-'+phase+'.jsonl'),listen_ports=ports,continuation=receipt)
        with self.diagnostics.operation(phase,'slot_restart'):
            for slot,config in launches.items(): apps.start(slot,config)
        self.phases.append(phase)
        print('PASS guarded_release checkpoint=continuity_'+phase,flush=True)


def main():
    from scripts.local_demo_preflight import PublicArgumentParser
    parser=PublicArgumentParser(); parser.add_argument('--node',required=True,type=Path); parser.add_argument('--signer',required=True,type=Path)
    parser.add_argument('--linux-tests-only',action='store_true')
    state=['preflight']; resource=['preflight']; continuity=None
    try:
        args=parser.parse_args(); gate.authorize()
        if args.linux_tests_only:
            linux_tests(args.node,args.signer); return 0
        continuity=Continuity()
        gate.guarded.run(args.node,args.signer,resource,election_journey=lambda **context:
            gate.election(args.node,args.signer,state,maintenance=continuity,validation_assets=assets(args.node),**context))
        require(continuity.phases==['OPEN','CLOSED','TALLIED','PUBLISHED'],'LIFECYCLE')
        print('PASS guarded_release checkpoint=complete',flush=True); return 0
    except BaseException as error:
        if continuity is not None: continuity.diagnostics.report(error)
        print('FAIL guarded_release checkpoint='+('election' if state[0]!='preflight' else 'preflight'),flush=True); return 1


if __name__=='__main__': raise SystemExit(main())
