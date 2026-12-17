"""State/SQL contract tests; not evidence of live PostgreSQL/VM restart."""
from copy import deepcopy
from unittest.mock import MagicMock, Mock
from uuid import UUID

import pytest

from tests.test_guarded_full_election import materials
from deployment import local_demo_policy as policy
from deployment.local_runtime_custody import Custody, service_package
from deployment.local_runtime_apps import public_keyset, private_key
from backend.crypto.credential_protocol import canonical_manifest, b64decode, verify_manifest
from crypto_interop.gate import make_manifest, signed_bundle
from scripts import local_demo_runtime as runtime


def fixture(materials, state, **changes):
    plan = policy.new_plan()
    keys = public_keyset(plan,Custody.public_inventory(materials))['synthetic-local']
    manifest = make_manifest(keys['ra_key'],keys['tally_key'])
    manifest.update({k:deepcopy(keys[k]) for k in ('ra_key','tally_key')})
    bundle = signed_bundle(manifest,private_key(service_package(materials,'admin'),'manifest_signing'))
    raw = canonical_manifest(manifest); sig = b64decode(bundle['signature'],64)
    _, digest = verify_manifest(bundle,b64decode(materials['keys']['manifest_signing']['pin'],32),manifest['election_id'])
    hashed = bytes.fromhex(digest); closed = state in {'CLOSED','TALLIED','PUBLISHED'}
    rows = dict(voting=(state,'FROZEN' if state == 'DRAFT' else state,state != 'DRAFT',hashed,hashed,raw,raw,hashed,sig),
        publication=(raw,sig,hashed,closed),policy=None if state == 'DRAFT' else (raw,sig,hashed,not closed),
        eligible=(True,), count=(1 if state == 'PUBLISHED' else 0,),
        reports=(1 if state in {'TALLIED','PUBLISHED'} else 0,))
    rows.update(changes)
    ra_setup,voting_setup = MagicMock(),MagicMock()
    ra = ra_setup.return_value.__enter__.return_value
    voting = voting_setup.return_value.__enter__.return_value
    def execute(sql,params=None):
        if sql.startswith(('SET','LOCK')): return Mock()
        key = ('voting' if 'SELECT e.status' in sql else 'publication' if 'FROM ra_admin.publications' in sql
            else 'policy' if 'FROM ra.credential_policies' in sql else 'eligible' if 'FROM ra.voter_eligibility' in sql
            else 'reports' if 'count(*) FROM voting.tally_reports' in sql
            else 'count' if 'count(*)' in sql else 'input' if '_input' in sql else 'public')
        return Mock(fetchone=lambda:rows.get(key,('retained',)))
    ra.execute.side_effect = voting.execute.side_effect = execute
    return plan,bundle,ra_setup,voting_setup,ra,voting,rows


@pytest.mark.parametrize('state',['DRAFT','OPEN','CLOSED','TALLIED','PUBLISHED'])
def test_resume_preserves_state_without_writes(materials,state,monkeypatch):
    from backend.board import verification
    plan,bundle,ra_setup,voting_setup,ra,voting,rows = fixture(materials,state)
    # Crypto/DB evidence validation is delegated to existing reviewed helpers.
    converted={'version':1}; published={**converted,'publication':{}}
    convert=Mock(return_value=converted); verify=Mock(side_effect=lambda value,*a,**k:value)
    monkeypatch.setattr(verification,'from_input',convert)
    monkeypatch.setattr(verification,'decode',lambda _:published)
    monkeypatch.setattr(verification,'verify',verify)
    rows['input']=({},); rows['public']=(b'public',)
    assert runtime.resume_election(plan,materials,bundle,ra_setup,voting_setup) == state
    sqls=[c.args[0] for conn in (ra,voting) for c in conn.execute.call_args_list]
    assert not any('set_voter_eligibility' in sql or sql.startswith(('UPDATE','INSERT','DELETE')) for sql in sqls)
    assert convert.call_count == (1 if state in {'TALLIED','PUBLISHED'} else 0)
    assert verify.call_count == (2 if state == 'PUBLISHED' else 1 if state == 'TALLIED' else 0)


def test_initial_binding_only_after_frozen_validation(materials,monkeypatch):
    plan,bundle,ra_setup,voting_setup,*_ = fixture(materials,'DRAFT')
    bind=Mock(); monkeypatch.setattr(runtime,'bind_election',bind)
    assert runtime.resume_election(plan,materials,bundle,ra_setup,voting_setup,initialize=True) == 'DRAFT'
    bind.assert_called_once()


@pytest.mark.parametrize('state',['OPEN','CLOSED','TALLIED','PUBLISHED'])
def test_initialize_never_regrants_retained_election(materials,state,monkeypatch):
    plan,bundle,ra_setup,voting_setup,*_ = fixture(materials,state)
    bind=Mock(); monkeypatch.setattr(runtime,'bind_election',bind)
    with pytest.raises(policy.ReviewRefused):
        runtime.resume_election(plan,materials,bundle,ra_setup,voting_setup,initialize=True)
    bind.assert_not_called()


@pytest.mark.parametrize('state,change',[
    ('OPEN',{'publication':None}),('OPEN',{'policy':None}),('OPEN',{'eligible':(False,)}),
    ('OPEN',{'count':(1,)}),('CLOSED',{'policy':(b'wrong',b'wrong',b'wrong',True)}),
    ('CLOSED',{'publication':(b'wrong',b'wrong',b'wrong',False)}),
    ('PUBLISHED',{'count':(0,)}),('TALLIED',{'reports':(0,)}),('CLOSED',{'reports':(1,)}),
    ('FINALIZING',{}),('UNKNOWN',{}),('OPEN',{'voting':None})])
def test_inconsistent_state_refused_without_grants(materials,state,change,monkeypatch):
    plan,bundle,ra_setup,voting_setup,*_ = fixture(materials,state,**change)
    bind=Mock(); monkeypatch.setattr(runtime,'bind_election',bind)
    with pytest.raises(policy.ReviewRefused): runtime.resume_election(plan,materials,bundle,ra_setup,voting_setup)
    bind.assert_not_called()


@pytest.mark.parametrize('field,value',[(0,'CLOSED'),(1,'CLOSED'),(2,False),(3,b'wrong'),(8,b'wrong')])
def test_cross_database_phase_and_signature_mismatch(materials,field,value):
    plan,bundle,ra_setup,voting_setup,ra,voting,rows = fixture(materials,'OPEN')
    row=list(rows['voting']); row[field]=value; rows['voting']=tuple(row)
    with pytest.raises(policy.ReviewRefused): runtime.resume_election(plan,materials,bundle,ra_setup,voting_setup)


def test_terminal_corrupt_evidence_refuses(materials,monkeypatch):
    from backend.board import verification
    plan,bundle,ra_setup,voting_setup,*_ = fixture(materials,'TALLIED')
    monkeypatch.setattr(verification,'from_input',Mock(side_effect=ValueError('invalid fixture')))
    with pytest.raises(ValueError): runtime.resume_election(plan,materials,bundle,ra_setup,voting_setup)


@pytest.mark.parametrize('state',['OPEN','CLOSED','TALLIED','PUBLISHED'])
@pytest.mark.parametrize('target',['publication','policy'])
def test_reversed_ra_closed_or_enabled_flag_refused(materials,state,target):
    plan,bundle,ra_setup,voting_setup,ra,voting,rows = fixture(materials,state)
    values=list(rows[target]); values[3]=not values[3]; rows[target]=tuple(values)
    with pytest.raises(policy.ReviewRefused): runtime.resume_election(plan,materials,bundle,ra_setup,voting_setup)


@pytest.mark.parametrize('state',['DRAFT','OPEN','CLOSED','TALLIED','PUBLISHED'])
def test_controller_starts_voter_workers_only_before_close(materials,state,monkeypatch,tmp_path):
    import json
    plan,bundle,*_ = fixture(materials,state)
    bundle_path=tmp_path/'local-election-bundle.json'; bundle_path.write_text(json.dumps(bundle))
    config=dict(registry_directory=str(tmp_path),accounts={'tally':[101,101],'publisher':[102,102]},
        python='python',python_digest='digest',node='node',node_digest='digest',signer='signer',signer_digest='digest',
        tally_evidence='evidence',publisher_evidence='mirror',custody_directory='custody')
    supervisor=MagicMock(); supervisor.stop.return_value=()
    monkeypatch.setattr(runtime,'Supervisor',lambda *a:supervisor)
    monkeypatch.setattr(runtime,'Custody',Mock(return_value=Mock(load=Mock(return_value=materials))))
    monkeypatch.setattr(runtime,'setup_factory',Mock())
    monkeypatch.setattr(runtime,'prompt',lambda _: 'test-only-passphrase')
    monkeypatch.setattr(runtime,'confirm',Mock())
    resume=Mock(return_value=state); monkeypatch.setattr(runtime,'resume_election',resume)
    answers=iter([str(bundle_path),'resume','stop'])
    monkeypatch.setattr('builtins.input',lambda _:next(answers))
    runtime.run(plan,config,None,None,materials)
    started=[call.args[0] for call in supervisor.start.call_args_list]
    assert started == ['voting','admin','tally','publisher','board','web_admin'] + (
        ['ra_a','ra_b','web_a','web_b'] if state in {'DRAFT','OPEN'} else [])
    assert resume.call_args.kwargs == {'initialize':False}
    supervisor.stop.assert_called_once()


def test_public_template_is_complete_and_inert():
    import json
    template=json.loads((policy.ROOT/'deployment/evote-local-runtime.template.json').read_text())
    assert set(template) == runtime.FIELDS
    assert set(template['accounts']) == set(policy.SERVICES)
    assert set(template['relay_accounts']) == {'ra','voting'}
    assert template['containers'] == {'ra':None,'voting':None}
    assert all(pair == [0,0] for pair in template['accounts'].values())
