"""Hosted-only complete election through owned internal PostgreSQL relays.

No database/host/role/DSN inputs. Uses the guarded CI resource controller and
reviewed real HTTP/Chromium/Tally/publication assertions. Not a VM deployer.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import hashlib
import logging
import os
from pathlib import Path
import secrets
import signal
import sys
import tempfile
from uuid import UUID, uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from pydantic import SecretStr

from backend.crypto.credential_protocol import b64decode, b64encode, verify_manifest
from deployment.local_demo_policy import ROLE_DATABASE, ReviewRefused, require, validate_plan
from deployment.local_runtime_apps import key_ids, private_key, public_keyset
from deployment.local_runtime_custody import _materials, service_package, Custody
from scripts import guarded_local_runtime_ci as guarded, full_election_e2e as full
from scripts.guarded_election_services import Applications, ExecutionClosure, authorize, closure_check, CLOSURE_CHECKS, fixture_identity_preflight
from scripts.guarded_election_services import TEARDOWN_SLOTS, TEARDOWN_OPERATIONS, teardown_failure
from scripts.local_demo_runtime import BINDING_CHECKS, bind_election, mirror_evidence

journey, guard, real = full.journey, full.guard, full.real
STAGES = full.STAGES | {'execution_closure','applications','transport_denials','guarded_connections',
    'service_admin','service_voting','service_tally','service_board','service_publisher','service_ra_a','service_ra_b',
    'service_admin_outsider','service_tally_wrong','election_detail','bundle_extract','bundle_verify',
    'ra_election_binding','tally_authentication','tally_authorization','ra_configuration','voter_authentication'}


def checkpoint(state, stage):
    require(stage in STAGES, 'CONFIG'); state[0] = stage
    print('PASS guarded_full_election checkpoint='+stage,flush=True)


@contextmanager
def operation(state, stage):
    require(stage in STAGES, 'CONFIG')
    state[0] = stage
    yield
    checkpoint(state,stage)


def exception_kind(error):
    # Exact types only: never emit exception messages, subclass names or arguments.
    return {ReviewRefused:'review_refused',KeyError:'key_error',TypeError:'type_error',ValueError:'value_error',
        AttributeError:'attribute_error',OSError:'os_error',RuntimeError:'runtime_error',
        AssertionError:'assertion_error',TimeoutError:'timeout_error'}.get(type(error),'other')



FINAL_OPERATIONS=frozenset({'admin_acl','ra_auth_acl','tally_acl','voter_logout','voter_invalidation',
    'tally_logout','publication_admin_logout','publication_admin_invalidation',
    'controller_admin_logout','controller_admin_invalidation'})
FINAL_HTTP_STATUSES=frozenset({200,204,400,401,403,404,409,422,429,500,503})


@contextmanager
def final_operation(operation,expected=None):
    require(type(operation) is str and operation in FINAL_OPERATIONS,'CONFIG')
    try:
        yield
    except BaseException as error:
        # Reporting is best effort; never replace the primary failure.
        try:
            message='FAIL guarded_final operation='+operation+' exception_kind='+exception_kind(error)
            actual=getattr(error,'http_status',None)
            if type(expected) is int and expected in FINAL_HTTP_STATUSES:
                message+=' expected_status='+str(expected)
                message+=' actual_status='+(str(actual) if type(actual) is int and actual in FINAL_HTTP_STATUSES else 'unknown')
            print(message,flush=True)
        except BaseException:pass
        raise


DIAGNOSTIC_OPERATIONS = frozenset({
 'browser_shutdown','frontend_shutdown','application_shutdown','snapshot_ra','snapshot_voting',
 'endpoints','evidence','relay_shutdown','historical_identity','candidate_identity','historical_plan',
 'runtime_contract','fixtures','custody','registry','generations','enrollment','preparation','activation',
 'boot_reapproval','rollback_target','rollback','restored_custody','relay_restart','sql_resource_compare',
 'evidence_compare','credentials','application_reinitialize','slot_restart','manager_cleanup','authorization_description','authorization_construction'})

class MaintenanceDiagnostics:
    """Fixed public labels only; retain the first failure across cleanup."""
    def __init__(self): self.first = None; self.secondary = []; self.first_error = None; self.secondary_errors = []

    @contextmanager
    def operation(self, phase, operation):
        require(phase in {'OPEN','CLOSED','TALLIED','PUBLISHED'} and operation in DIAGNOSTIC_OPERATIONS,'CONFIG')
        try:
            yield
        except BaseException as error:
            if self.first is None:
                self.first = (phase,operation,exception_kind(error)); self.first_error = error
            elif len(self.secondary)<32:
                self.secondary.append((phase,operation,exception_kind(error))); self.secondary_errors.append(error)
            raise
        else:
            print('PASS guarded_maintenance phase='+phase+' operation='+operation,flush=True)

    def call(self, phase, operation, function, *args, **kwargs):
        with self.operation(phase,operation): return function(*args,**kwargs)

    def report(self, error):
        from deployment.local_runtime_transition import refusal_details
        def detail(value):
            return ''.join(' '+key+'='+item for key,item in refusal_details(value).items())
        if self.first is not None:
            phase,operation,kind = self.first
            print('FAIL guarded_maintenance phase='+phase+' operation='+operation+' exception_kind='+kind+detail(self.first_error),flush=True)
        seen_errors = {id(self.first_error)}
        for index,(phase,operation,kind) in enumerate(self.secondary):
            propagated = id(self.secondary_errors[index]) in seen_errors
            seen_errors.add(id(self.secondary_errors[index]))
            print('INFO guarded_maintenance relation=secondary phase='+phase+' operation='+operation+' exception_kind='+kind+' attribution='+('propagated' if propagated else 'independent')+detail(self.secondary_errors[index]),flush=True)
        teardown_diagnostics(self.first_error if self.first_error is not None else error)
        if self.first_error is not None and error is not self.first_error:
            teardown_diagnostics(error)


def teardown_diagnostics(error):
    pending, seen = [(error,'primary')], set()
    while pending and len(seen)<32:
        current, relation = pending.pop(0)
        if id(current) in seen: continue
        seen.add(id(current))
        slot = getattr(current,'teardown_slot',None)
        operation = getattr(current,'teardown_operation',None)
        if isinstance(slot,str) and slot in TEARDOWN_SLOTS and isinstance(operation,str) and operation in TEARDOWN_OPERATIONS:
            print('INFO guarded_full_election teardown_slot='+slot+' operation='+operation+
                ' relation='+relation+' exception_kind='+exception_kind(current),flush=True)
        for field in ('failures','cleanup_failures'):
            pending.extend((child,field) for child in getattr(current,field,()) if isinstance(child,BaseException))


@contextmanager
def fixture(setup, kind):
    require(kind in {'ra','voting'}, 'ROLE')
    with setup(kind)() as conn:
        conn.execute('SET LOCAL ROLE '+kind+'_owner')
        yield conn


def transport_denials(transport, factories):
    """Real endpoint fencing, not a supplied/mock Docker observation."""
    for kind, role in (('ra','ra_auth_login'),('voting','voting_ballot_login')):
        for field in ('container_id','network_id'):
            child = transport.children[kind]; original = child.endpoint
            try:
                # A deliberately stale retained identity is compared with fresh
                # REAL Docker inspection. This is not a fake inspection result
                # or an actual container replacement; report that distinction.
                child.endpoint = replace(original,**{field:'0'*64})
                try: transport.verify(kind)
                except ReviewRefused as error:
                    require(error.code == 'IDENTITY' and error.container_predicate == 'relay_endpoint_changed', 'IDENTITY')
                else: raise AssertionError('Changed endpoint identity accepted')
                try:
                    with factories[role](): pass
                except ReviewRefused as error: require(error.code == 'IDENTITY', 'IDENTITY')
                else: raise AssertionError('Unverified SQL endpoint accepted')
            finally: child.endpoint = original
            # Invalidation closes the old worker/lease. Restart collects a fresh
            # live endpoint and rechecks image/network/socket/pidfd ownership.
            transport.restart(kind)
            with factories[role](): pass


@contextmanager
def application_resources(plan, transport, signer, *, validation_assets=None):
    closure = ExecutionClosure(plan,signer) if validation_assets is None else ExecutionClosure(plan,signer,validation_assets=validation_assets)
    directory = None; apps = None
    try:
        with closure_check('private_directory'):
            directory = tempfile.TemporaryDirectory(prefix='evote-election-private-',dir='/run')
            os.chmod(directory.name,0o711)
        with closure_check('private_journal'):
            apps = Applications(plan,transport,closure,Path(directory.name)/'children.jsonl')
        yield closure,Path(directory.name),apps
    finally:
        primary = sys.exc_info()[1]
        cleanup = None
        try:
            if apps is not None:
                apps.close()
                print('PASS guarded_full_election checkpoint=application_shutdown',flush=True)
        except BaseException as error:
            cleanup = teardown_failure(error,'controller','applications')
        # Older/unclassified shutdown errors preserve resources by default.
        preserve = bool(getattr(primary,'preserve_resources',False)) or (
            cleanup is not None and getattr(cleanup,'preserve_resources',True))
        if preserve:
            if directory is not None: directory._finalizer.detach()
        else:
            actions = ([(directory.cleanup,'private_directory')] if directory is not None else [])+[(closure.close,'execution_closure')]
            for action, operation_name in actions:
                try:
                    action()
                    print('PASS guarded_full_election checkpoint='+operation_name+'_cleanup',flush=True)
                except BaseException as error:
                    teardown_failure(error,'controller',operation_name)
                    if cleanup is None: cleanup = error
                    else: cleanup.cleanup_failures = (*getattr(cleanup,'cleanup_failures',()),error)
                    preserve = True
        if cleanup is not None:
            failure = primary if primary is not None else cleanup
            if primary is not None:
                primary.cleanup_failures = (*getattr(primary,'cleanup_failures',()),cleanup)
            failure.preserve_resources = preserve
            raise failure


class Publication(full.Publication):
    """Supply guarded capabilities; inherit all publication/evidence/ACL checks."""
    def configure(self, db, factories, apps, config, payload, plan, directory, evidence, principal,
                  admin_origin, admin_password, election, tally_token):
        self.db, self.election, self.evidence, self.directory = db,election,evidence,directory
        self.principal = principal
        self.publisher, self.reader = factories['voting_publication_login'],factories['voting_board_login']
        self.admin, self.tally = factories['voting_admin_login'],factories['voting_tally_login']
        ids, public = key_ids(plan), Custody.public_inventory(payload)
        self.trust_config = dict(authority=public['manifest_signing']['pin'],evidence=public['evidence_signing']['pin'],
            evidence_key_id=ids['evidence'],publication=public['publication_signing']['pin'],publication_key_id=ids['publication'])
        self.trust = full.trust_value(self.trust_config)
        self.sign = private_key(service_package(payload,'publisher'),'publication_signing').sign
        self.stage[0] = 'service_publisher'
        self.pub_origin = apps.start('publisher',config('publisher',evidence_directory=str(evidence)))
        checkpoint(self.stage,'service_publisher')
        self.stage[0] = 'service_board'
        self.board_origin = apps.start('board',config('board'))
        checkpoint(self.stage,'service_board')
        self.token = guard.http(admin_origin,'/api/v1/admin/auth/login',200,method='POST',
            data={'username':payload['verifiers']['admin']['username'],'password':admin_password})['access_token']
        outsider = uuid4()
        with db.voting_fixture() as conn:
            conn.execute("INSERT INTO voting_admin.principals(admin_id,role,is_active) VALUES(%s,'ELECTION_ADMIN',true)",(outsider,))
        self.stage[0] = 'service_admin_outsider'
        other = apps.start('admin_outsider',config('admin',test_principal=str(outsider)))
        other_token = guard.http(other,'/api/v1/admin/auth/login',200,method='POST',
            data={'username':payload['verifiers']['admin']['username'],'password':admin_password})['access_token']
        self.publish(403,other_token); self.publish(401,tally_token); self.publish(409)
        self.get('/results',404)
        guard.http(other,'/api/v1/admin/auth/logout',204,method='POST',data={},token=other_token)
        self.secret_checks = [other_token,self.token,admin_password,str(principal),str(outsider),
            *payload['passwords'].values(),*[k['unlock'] for k in payload['keys'].values()]]
        checkpoint(self.stage,'publisher_authorization')


def election(node, signer, state, *, maintenance=None, validation_assets=None, **context):
    authorize()
    plan, setup, factories, transport = (context[k] for k in ('plan','setup','factories','transport'))
    validate_plan(plan)
    fixture_identity_preflight(plan,transport)
    checkpoint(state,'guarded_connections')
    db = real.Connections(lambda:fixture(setup,'ra'),factories['ra_auth_login'],factories['ra_issuance_login'],
        lambda:fixture(setup,'voting'),factories['voting_ballot_login'])
    state[0] = 'transport_denials'
    transport_denials(transport,factories)
    checkpoint(state,'transport_denials')
    with ExitStack() as resources:
        # Public code is sealed before any private material is generated.
        state[0] = 'execution_closure'
        closure,directory,apps = resources.enter_context(application_resources(plan,transport,signer,validation_assets=validation_assets))
        fronts = resources.enter_context(ExitStack())
        checkpoint(state,'execution_closure')
        state[0] = 'applications'
        evidence = directory/'tally'; evidence.mkdir(mode=0o700)
        tally_uid = apps.accounts['tally'][0]; os.chown(evidence,*apps.accounts['tally'])
        mirror = directory/'publisher'; mirror.mkdir(mode=0o750)
        os.chown(mirror,0,apps.accounts['publisher'][1]); os.chmod(mirror,0o750)
        credentials = {name:SecretStr(secrets.token_urlsafe(48)) for name in ('admin','tally','voter_a','voter_b')}
        payload = _materials(credentials)
        payload['passwords'] = {name:context['passwords'][name].get_secret_value() for name in ROLE_DATABASE}
        # Setup credentials remain exclusively in the trusted resource controller.
        custody_setup = dict(payload['setup'])
        payload['setup'].clear()
        public = Custody.public_inventory(payload); pin = b64decode(public['manifest_signing']['pin'],32)
        snapshot_pin = b64decode(public['evidence_signing']['pin'],32)
        def config(service, **extra):
            return dict(service=service,plan=plan,package=service_package(payload,service),**extra)
        def start(service, **extra):
            state[0] = 'service_'+service
            origin = apps.start(service,config(service,**extra))
            checkpoint(state,'service_'+service)
            return origin
        voting_origin = start('voting')
        admin_origin = start('admin')
        principal, operator = UUID(plan['identifiers']['admin']),UUID(plan['identifiers']['tally'])
        voters = tuple(UUID(plan['identifiers'][v]) for v in ('voter_a','voter_b'))
        admin_password = credentials['admin'].get_secret_value()
        token = guard.http(admin_origin,'/api/v1/admin/auth/login',200,method='POST',
            data={'username':payload['verifiers']['admin']['username'],'password':admin_password})['access_token']
        state[0] = 'admin_draft'
        election_id, base = guard.create_election(admin_origin,token,db,principal,voters[0],'accepted',
            pin,public_keyset(plan,public),state,keyset_id='synthetic-local')
        with operation(state,'election_detail'):
            detail = guard.http(admin_origin,base,200,token=token)
        with operation(state,'bundle_extract'):
            bundle = detail['bundle']
        with operation(state,'bundle_verify'):
            manifest,digest = verify_manifest(bundle,pin,str(election_id))
        with operation(state,'ra_election_binding'):
            require(bind_election(plan,payload,bundle,setup('ra')) == election_id, 'IDENTITY')
        tally_origin = start('tally',evidence_directory=str(evidence))
        tally_password = credentials['tally'].get_secret_value()
        with operation(state,'tally_authentication'):
            tally_token = journey.tally_http(tally_origin,'auth/login',200,
                body={'username':payload['verifiers']['tally']['username'],'password':tally_password})['access_token']
        with operation(state,'tally_authorization'):
            journey.tally_http(tally_origin,'auth/me',401,token=token)
        path = 'elections/'+str(election_id)
        def start_ra(service):
            with operation(state,'ra_configuration'):
                signer_digest=hashlib.sha256((closure.root/'signer').read_bytes()).hexdigest()
            return start(service,election_bundle=bundle,signer=str(closure.root/'signer'),
                signer_digest=signer_digest)
        first_ra = start_ra('ra_a')
        with operation(state,'voter_authentication'):
            probe = guard.http(first_ra,'/api/v1/ra/auth/login',200,method='POST',
                data={'username':payload['verifiers']['voter_a']['username'],
                      'password':credentials['voter_a'].get_secret_value()})['access_token']
        state[0] = 'open_interrupted'
        transition_config=config('admin',election_bundle=bundle)
        if maintenance is not None:
            from scripts.guarded_election_services import transition_binding
            transition_config['transition_checkpoint']=dict(start='INITIAL',stop='OPEN',binding=transition_binding(transition_config))
        transitions = apps.start('admin_transitions',transition_config)
        guard.http(transitions,base+'/open',503,method='POST',data={},token=token)
        guard.policy_state(db,election_id,'OPEN',False,None)
        with db.ra_fixture() as conn:
            require(conn.execute("SELECT key_state FROM ra.ra_signing_keys WHERE election_id=%s",
                (election_id,)).fetchall() == [('STAGED',)], 'IDENTITY')
        guard.http(first_ra,'/api/v1/ra/elections',503,token=probe)
        journey.assert_ballots(db,election_id,(),[])
        checkpoint(state,'open_interrupted')
        state[0] = 'open_reconciled'
        guard.http(transitions,base+'/open',200,method='POST',data={},token=token)
        guard.policy_state(db,election_id,'OPEN',True,True)
        listed = guard.http(first_ra,'/api/v1/ra/elections',200,token=probe)['elections']
        require(len(listed)==1 and listed[0]['bundle']==bundle, 'IDENTITY')
        guard.http(first_ra,'/api/v1/ra/auth/logout',204,method='POST',token=probe)
        checkpoint(state,'open_reconciled')
        journey.tally_http(tally_origin,path+'/run',409,token=tally_token,body={},error_code='CONFLICT')
        checkpoint(state,'open_tally_denied')
        publication = Publication(state)
        publication.configure(db,factories,apps,config,payload,plan,directory,mirror,principal,
            admin_origin,admin_password,election_id,tally_token)
        receipts, authenticated = [], []
        with ExitStack() as browsers:
            for index,(service,voter) in enumerate(zip(('ra_a','ra_b'),voters)):
                origin = first_ra if index == 0 else start_ra(service)
                name = ('voter_a','voter_b')[index]; username = payload['verifiers'][name]['username']
                password = credentials[name].get_secret_value()
                voter_token = guard.http(origin,'/api/v1/ra/auth/login',200,method='POST',
                    data={'username':username,'password':password})['access_token']
                require(guard.http(origin,'/api/v1/ra/auth/me',200,token=voter_token) == {'voter_id':str(voter)}, 'IDENTITY')
                checkpoint(state,'voter_a_authenticated' if index == 0 else 'voter_b_authenticated')
                authenticated.append((origin,voter_token,voter,username,password))
                journey.e2e_auth.check_session(db.ra_fixture,voter,voter_token)
                if index == 1: journey.e2e_auth.check_authentication(authenticated,db.ra_fixture,db.ra_auth,election_id)
                publication.reject_voter(voter_token)
                guard.http(admin_origin,'/api/v1/admin/elections',401,token=voter_token)
                journey.tally_http(tally_origin,'auth/me',401,token=voter_token)
                front = fronts.enter_context(real.frontend(node,origin,voting_origin,pin,child_factory=apps.public_child))
                state[0] = 'browser'
                receipt = browsers.enter_context(journey.browser(node,dict(origin=front,username=username,password=password,
                    passphrase=secrets.token_urlsafe(48),election_id=str(election_id),candidate='AB'[index]),child_factory=apps.public_child))
                require(receipt not in receipts, 'IDENTITY'); receipts.append(receipt)
                journey.assert_ballots(db,election_id,voters[:index+1],receipts)
                checkpoint(state,'accepted_first' if index == 0 else 'accepted_second')
            def retain(phase):
                nonlocal token,tally_token
                if maintenance is None: return
                maintenance(phase,plan=plan,payload=payload,custody_setup=custody_setup,apps=apps,closure=closure,
                    directory=directory,setup=setup,factories=factories,transport=transport,evidence=evidence,mirror=mirror,
                    passwords=context['passwords'],lifecycle_bootstrap=context['lifecycle_bootstrap'])
                # Normal reauthentication is OUTSIDE the maintenance snapshot.
                controller_session=guard.http(admin_origin,'/api/v1/admin/auth/login',200,method='POST',
                    data={'username':payload['verifiers']['admin']['username'],'password':admin_password})['access_token']
                publication_session=guard.http(admin_origin,'/api/v1/admin/auth/login',200,method='POST',
                    data={'username':payload['verifiers']['admin']['username'],'password':admin_password})['access_token']
                require(controller_session!=publication_session,'IDENTITY')
                token,publication.token=controller_session,publication_session
                tally_token=journey.tally_http(tally_origin,'auth/login',200,body={
                    'username':payload['verifiers']['tally']['username'],'password':tally_password})['access_token']
                for index,(origin,_,voter,username,password) in enumerate(authenticated):
                    bearer=guard.http(origin,'/api/v1/ra/auth/login',200,method='POST',data={'username':username,'password':password})['access_token']
                    authenticated[index]=(origin,bearer,voter,username,password)
            if maintenance is not None:
                # Release browser/frontend processes before maintenance. This
                # additional journey tests receipt recovery while OPEN; the
                # unchanged default gate retains post-Tally browser recovery.
                maintenance.diagnostics.call('OPEN','browser_shutdown',browsers.close)
                maintenance.diagnostics.call('OPEN','frontend_shutdown',fronts.close)
                retain('OPEN')
            state[0] = 'close_interrupted'
            guard.http(transitions,base+'/close',503,method='POST',data={},token=token)
            guard.policy_state(db,election_id,'CLOSED',False,True)
            journey.tally_http(tally_origin,path+'/run',409,token=tally_token,body={},error_code='CONFLICT')
            with db.voting_fixture() as conn:
                require(conn.execute('SELECT count(*) FROM voting.tally_jobs WHERE election_id=%s',(election_id,)).fetchone() == (0,), 'IDENTITY')
            checkpoint(state,'close_interrupted')
            guard.http(transitions,base+'/close',200,method='POST',data={},token=token)
            guard.policy_state(db,election_id,'CLOSED',True,False); checkpoint(state,'close_reconciled')
            retain('CLOSED')
            state[0] = 'tally'
            result = journey.tally_http(tally_origin,path+'/run',200,token=tally_token,body={})
            journey.verify_report(result,election_id,digest,manifest['candidates'],snapshot_pin,signing_key_id=key_ids(plan)['evidence'])
            journey.verify_database(db,election_id,result,snapshot_pin,evidence,signing_key_id=key_ids(plan)['evidence'])
            checkpoint(state,'tally'); checkpoint(state,'evidence')
            retain('TALLIED')
            require(journey.tally_http(tally_origin,path+'/run',200,token=tally_token,body={}) == result
                and journey.tally_http(tally_origin,path+'/report',200,token=tally_token) == result, 'IDENTITY')
            journey.verify_database(db,election_id,result,snapshot_pin,evidence,signing_key_id=key_ids(plan)['evidence'])
            checkpoint(state,'idempotency')
            wrong = config('tally',evidence_directory=str(evidence))
            wrong['package']['public']['manifest_signing']['pin'] = b64encode(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
                serialization.Encoding.Raw,serialization.PublicFormat.Raw))
            state[0] = 'service_tally_wrong'
            wrong_origin = apps.start('tally_wrong',wrong)
            wrong_token = journey.tally_http(wrong_origin,'auth/login',200,
                body={'username':payload['verifiers']['tally']['username'],'password':tally_password})['access_token']
            journey.tally_http(wrong_origin,path+'/report',503,token=wrong_token,error_code='INTEGRITY')
            journey.tally_http(wrong_origin,'auth/logout',204,token=wrong_token,body={})
            require(journey.tally_http(tally_origin,path+'/report',200,token=tally_token) == result, 'IDENTITY')
            checkpoint(state,'configuration_rejected')
            mirror_evidence(evidence,mirror,tally_uid,apps.accounts['publisher'][1])
            publication.finish(result,receipts,authenticated,operator,tally_token)
            retain('PUBLISHED')
            state[0] = 'receipts'
        journey.assert_ballots(db,election_id,voters,receipts); checkpoint(state,'receipts')
        state[0] = 'acl'
        with final_operation('admin_acl'):
            guard.admin_acl(db,factories['voting_admin_login'],factories['ra_election_publisher_login'])
        with final_operation('ra_auth_acl'):
            journey.e2e_auth.check_acl(db.ra_auth,(db.ra_issue,factories['ra_election_publisher_login']),db.ra_fixture)
        with final_operation('tally_acl'):
            journey.tally_ci.check_acl(factories['voting_tally_login'],db.voting_runtime,db.voting_fixture)
        for origin, bearer, _, _, _ in authenticated:
            with final_operation('voter_logout',204):
                guard.http(origin,'/api/v1/ra/auth/logout',204,method='POST',token=bearer)
            with final_operation('voter_invalidation',401):
                guard.http(origin,'/api/v1/ra/auth/me',401,token=bearer)
        with final_operation('tally_logout',204):
            journey.tally_http(tally_origin,'auth/logout',204,token=tally_token,body={})
        for owner,bearer in (('publication_admin',publication.token),('controller_admin',token)):
            with final_operation(owner+'_logout',204):
                guard.http(admin_origin,'/api/v1/admin/auth/logout',204,method='POST',data={},token=bearer)
            with final_operation(owner+'_invalidation',401):
                guard.http(admin_origin,'/api/v1/admin/auth/me',401,token=bearer)
        checkpoint(state,'acl')
        if maintenance is not None:
            maintenance.finish(plan=plan,payload=payload,custody_setup=custody_setup,apps=apps,closure=closure,
                directory=directory,setup=setup,factories=factories,transport=transport,evidence=evidence,mirror=mirror,
                passwords=context['passwords'],lifecycle_bootstrap=context['lifecycle_bootstrap'])
        # Browser/frontend contexts close before service pidfds, then the public
        # execution closure, relays and exact CI-owned DB resources (outer scope).
    checkpoint(state,'cleanup')


def main():
    from scripts.local_demo_preflight import PublicArgumentParser
    parser = PublicArgumentParser(description=__doc__)
    parser.add_argument('--node',required=True,type=Path); parser.add_argument('--signer',required=True,type=Path)
    state, resource_state = ['preflight'], ['preflight']
    try:
        args = parser.parse_args(); authorize(); logging.disable(logging.CRITICAL)
        def terminate(_signal,_frame): raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM,terminate)
        guarded.run(args.node,args.signer,resource_state,
            election_journey=lambda **context:election(args.node,args.signer,state,**context))
        print('PASS guarded_full_election checkpoint=complete',flush=True)
        return 0
    except BaseException as error:
        teardown_diagnostics(error)
        suffix = ' exception_kind='+exception_kind(error)
        binding = getattr(error,'binding_check',None)
        if isinstance(binding,str) and binding in BINDING_CHECKS: suffix += ' binding_check='+binding
        if getattr(error,'cleanup_failures',()): suffix += ' cleanup_failure=true'
        if len(getattr(error,'failures',())) > 1: suffix += ' multiple_failures=true'
        if getattr(error,'preserve_resources',False): suffix += ' resources_preserved=true'
        code = getattr(error,'closure_check',None)
        if isinstance(code,str) and code in CLOSURE_CHECKS: suffix += ' predicate='+code
        if state[0] == 'preflight': print(guarded.failure(resource_state,error)+suffix,flush=True)
        else:
            label = state[0] if state[0] in STAGES else 'preflight'
            message = full.failure(label,error).replace('full_election_e2e','guarded_full_election')
            if label not in full.STAGES: message = message.replace('stage=preflight','stage='+label)
            print(message+suffix,flush=True)
        return 1


if __name__ == '__main__': raise SystemExit(main())
