"""Driver/negative-probe contracts only; no Docker, database or network use."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import psycopg
from psycopg import errors, generators, pq

from deployment import local_demo_policy as policy
from scripts import guarded_local_runtime_ci as gate


def denial(plan,kind='ra',reason='password'):
    spec = policy.database_spec(plan,kind)
    login = kind+'_migrator_login'
    database = spec['name'] if reason == 'password' else policy.database_spec(plan,'voting' if kind == 'ra' else 'ra')['name']
    detail = f'password authentication failed for user "{login}"' if reason == 'password' else f'database "{database}" does not exist'
    raw = f'connection to server at "127.0.0.1", port {spec["port"]} failed: FATAL:  {detail}\n'.encode('ascii')
    conn = errors.FinishedPGconn(host=b'127.0.0.1',hostaddr=b'127.0.0.1',port=str(spec['port']).encode(),
        user=login.encode(),db=database.encode(),status=pq.ConnStatus.BAD,
        transaction_status=pq.TransactionStatus.UNKNOWN,used_password=True,error_message=raw)
    return psycopg.OperationalError('SYNTHETIC_PRIVATE_ERROR_CANARY',pgconn=conn)


@pytest.mark.parametrize('kind',['ra','voting'])
@pytest.mark.parametrize('reason',['password','database'])
def test_exact_expected_handshake_denials_pass_without_sqlstate_and_never_print(kind,reason,capsys):
    plan = policy.new_plan(); error = denial(plan,kind,reason)
    assert error.sqlstate is None
    gate.verify_connection_denial(plan,kind,reason,error)
    captured = capsys.readouterr(); assert captured.out == captured.err == ''


def test_installed_driver_failed_poll_loses_sqlstate_but_retains_connection_metadata(monkeypatch):
    # Exercise the installed driver's real polling/error construction with a
    # failed-poll double. This proves exception semantics, not a real PG login.
    plan = policy.new_plan(); original = denial(plan).pgconn
    fake = SimpleNamespace(**vars(original)); fake.status = pq.ConnStatus.STARTED
    def poll(): fake.status = pq.ConnStatus.BAD; return pq.PollingStatus.FAILED
    fake.connect_poll = poll; fake.finish = Mock(); fake.get_error_message = lambda encoding:'SYNTHETIC_PRIVATE_ERROR_CANARY'
    monkeypatch.setattr(generators.pq,'PGconn',SimpleNamespace(connect_start=Mock(return_value=fake)))
    with pytest.raises(psycopg.OperationalError) as caught: next(generators._connect(''))
    assert type(caught.value) is psycopg.OperationalError and caught.value.sqlstate is None
    fake.finish.assert_called_once_with()
    gate.verify_connection_denial(plan,'ra','password',caught.value)


@pytest.mark.parametrize('field,value',[
    ('host',b'other'),('hostaddr',b'0.0.0.0'),('port',b'5432'),('user',b'postgres'),('db',b'ra_db'),
    ('status',pq.ConnStatus.OK),('transaction_status',pq.TransactionStatus.IDLE),('used_password',False),
    ('error_message',b'connection refused'),('error_message',b'connection timeout expired'),
    ('error_message',b'no password supplied'),('error_message',b'definition of service "" not found'),
    ('error_message',b'SYNTHETIC_PRIVATE_ERROR_CANARY'),('error_message',b'x'*2049),
    ('error_message','not bytes'),('error_message',None),
])
def test_wrong_target_metadata_or_generic_connection_failure_cannot_pass(field,value,capsys):
    plan = policy.new_plan(); error = denial(plan); setattr(error.pgconn,field,value)
    with pytest.raises(policy.ReviewRefused) as caught: gate.verify_connection_denial(plan,'ra','password',error)
    assert str(caught.value) == 'Local demo review refused'
    assert gate.failure(['denials'],caught.value) == 'FAIL guarded_local_runtime stage=denials category=assertion_error sqlstate=unavailable'
    captured = capsys.readouterr(); assert captured.out == captured.err == ''


@pytest.mark.parametrize('change',['severity','reason','extra_line','missing_newline','prefix','other_kind','other_reason'])
def test_similar_but_unexpected_failure_text_or_expected_case_is_rejected(change):
    plan = policy.new_plan(); error = denial(plan); kind,reason = 'ra','password'
    raw = error.pgconn.error_message
    if change == 'severity': raw = raw.replace(b'FATAL:',b'ERROR:')
    elif change == 'reason': raw = raw.replace(b'password authentication failed',b'permission denied')
    elif change == 'extra_line': raw += b'SYNTHETIC_PRIVATE_ERROR_CANARY\n'
    elif change == 'missing_newline': raw = raw[:-1]
    elif change == 'prefix': raw = b'SYNTHETIC_PRIVATE_ERROR_CANARY '+raw
    elif change == 'other_kind': kind = 'voting'
    elif change == 'other_reason': reason = 'database'
    error.pgconn.error_message = raw
    with pytest.raises(policy.ReviewRefused): gate.verify_connection_denial(plan,kind,reason,error)


@pytest.mark.parametrize('error',[RuntimeError('SYNTHETIC_PRIVATE_ERROR_CANARY'),
    psycopg.OperationalError('SYNTHETIC_PRIVATE_ERROR_CANARY'),psycopg.errors.ConnectionTimeout('SYNTHETIC_PRIVATE_ERROR_CANARY'),
    psycopg.errors.InvalidPassword('SYNTHETIC_PRIVATE_ERROR_CANARY'),psycopg.errors.InvalidCatalogName('SYNTHETIC_PRIVATE_ERROR_CANARY')])
def test_untyped_missing_connection_or_query_error_is_not_a_handshake_denial(error):
    with pytest.raises(policy.ReviewRefused): gate.verify_connection_denial(policy.new_plan(),'ra','password',error)


def test_denial_probes_keep_success_failure_and_direct_sql_acl_assertions():
    text = (policy.ROOT/'scripts/guarded_local_runtime_ci.py').read_text()
    assert "verify_connection_denial(plan,kind,'password',error)" in text
    assert "verify_connection_denial(plan,kind,'database',error)" in text
    assert text.count("else: require(False, 'ROLE')") == 2
    assert "except psycopg.errors.InsufficientPrivilege as error: require(error.sqlstate == '42501','ROLE')" in text
    assert "transport.verify(kind)" in text and "passfile='/dev/null'" in text
