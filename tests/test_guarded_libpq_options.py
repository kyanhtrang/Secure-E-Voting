"""Offline connection-option tests. No database, valid endpoint or user files."""
import ast
import os
import stat
import subprocess
import sys
from unittest.mock import MagicMock, Mock

import pytest
from pydantic import SecretStr

from deployment import local_demo_policy as policy, local_runtime_database as db
from scripts import guarded_local_runtime_ci as gate, local_demo_runtime as cli


@pytest.mark.parametrize('empty_service', [True, False])
def test_native_libpq_service_expansion_precedes_invalid_endpoint_validation(tmp_path, empty_service):
    # Invalid numeric connection options cannot reach a database. All service /
    # password file discovery is redirected to our own empty synthetic files.
    service = tmp_path/'synthetic-service.conf'; service.write_bytes(b'')
    password = tmp_path/'synthetic-passfile'; password.write_bytes(b'')
    password.chmod(0o600)
    if os.name == 'posix': assert stat.S_IMODE(password.stat().st_mode) == 0o600
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith('PG')}
    env.update(PGSERVICEFILE=str(service), PGSYSCONFDIR=str(tmp_path),
               PGPASSFILE=str(password), HOME=str(tmp_path), APPDATA=str(tmp_path))
    code = '''
import sys
from psycopg import pq
base = b"hostaddr=INVALID_SYNTHETIC_ADDRESS port=NOT_A_PORT dbname=synthetic user=synthetic"
empty = sys.argv[1] == 'yes'
conn = pq.PGconn.connect_start((b"service='' " if empty else b'') + base)
try:
    assert conn.status == pq.ConnStatus.BAD
    error = conn.error_message
    if empty:
        assert b'definition of service "" not found' in error
    else:
        assert b'invalid integer value' in error and b'port' in error
finally:
    conn.finish()
print('PASS offline_libpq_option_rejection')
'''
    result = subprocess.run([sys.executable,'-I','-c',code,'yes' if empty_service else 'no'],
        env=env,capture_output=True,text=True,timeout=10)
    assert result.returncode == 0, 'offline_libpq_option_rejection_failed'
    assert result.stdout.strip() == 'PASS offline_libpq_option_rejection' and result.stderr == ''


def test_all_guarded_connection_sites_omit_service_and_keep_explicit_passfile_and_destination():
    calls = []
    for name in ('deployment/local_runtime_database.py','scripts/guarded_local_runtime_ci.py','scripts/local_demo_runtime.py'):
        tree = ast.parse((policy.ROOT/name).read_text(encoding='utf-8'))
        calls.extend(n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
            and isinstance(n.func.value,ast.Name) and n.func.value.id == 'psycopg' and n.func.attr == 'connect')
    assert len(calls) == 6
    for call in calls:
        options = {k.arg:k.value for k in call.keywords}
        assert 'service' not in options and None not in options and not call.args
        assert ast.literal_eval(options['passfile']) == '/dev/null'
        assert ast.literal_eval(options['hostaddr']) == '127.0.0.1'
        assert {'host','port','dbname','user','password','sslmode','connect_timeout'} <= options.keys()


@pytest.mark.parametrize('variable', ['PGSERVICE','PGSERVICEFILE','PGSYSCONFDIR','PGPASSFILE',
                                   'PGHOST','PGHOSTADDR','PGPORT','PGDATABASE','PGUSER','PGOPTIONS'])
def test_ambient_libpq_configuration_is_rejected_before_boundary_or_connect(monkeypatch, variable):
    boundary = Mock(); connect = Mock(); monkeypatch.setattr(db.psycopg,'connect',connect)
    factory = db.connection_factory(policy.new_plan(),'ra_a','ra_auth_login',SecretStr('synthetic-test-only'),boundary=boundary)
    monkeypatch.setenv(variable,'SYNTHETIC_BLOCKED')
    with pytest.raises(policy.ReviewRefused) as caught: factory()
    assert 'SYNTHETIC_BLOCKED' not in str(caught.value)
    boundary.assert_not_called(); connect.assert_not_called()


@pytest.mark.parametrize('kind', ['ra','voting'])
@pytest.mark.parametrize('maintenance', [True, False])
def test_ci_connection_keeps_hosted_guard_transport_and_sql_identity(monkeypatch, kind, maintenance):
    plan = policy.new_plan(); spec = policy.database_spec(plan,kind)
    login = 'postgres' if maintenance else kind+'_migrator_login'
    conn = MagicMock()
    conn.execute.return_value.fetchone.return_value = ('postgres','postgres','postgres','postgres','synthetic-comment',180000) if maintenance else (
        spec['name'],login,login,spec['owner'],spec['marker'],180000)
    guard = Mock(); transport = Mock(); connect = Mock(return_value=conn)
    monkeypatch.setattr(gate.ci,'require_ci',guard); monkeypatch.setattr(gate.psycopg,'connect',connect)
    assert gate.raw_connect(plan,kind,login,SecretStr('synthetic-test-only'),transport=transport,maintenance=maintenance) is conn
    guard.assert_called_once_with(); transport.verify.assert_called_once_with(kind)
    options = connect.call_args.kwargs
    assert 'service' not in options and options['passfile'] == '/dev/null'
    assert options['port'] == spec['port'] and options['user'] == login and options['autocommit'] is maintenance
    conn.execute.assert_called_once_with(gate.IDENTITY_SQL)


@pytest.mark.parametrize('kind', ['ra','voting'])
def test_operator_setup_still_verifies_environment_container_and_database(monkeypatch, kind):
    plan = policy.new_plan(); boundary = Mock(); conn = MagicMock(); connect = Mock(return_value=conn)
    identity = Mock(); monkeypatch.setattr(cli.psycopg,'connect',connect); monkeypatch.setattr(cli,'setup_identity',identity)
    factory = cli.setup_factory(plan,kind,boundary,SecretStr('synthetic-test-only'))
    assert factory() is conn
    boundary.verify.assert_called_once_with(kind); identity.assert_called_once_with(conn,plan,kind)
    assert 'service' not in connect.call_args.kwargs and connect.call_args.kwargs['passfile'] == '/dev/null'
    monkeypatch.setenv('PGSERVICE','SYNTHETIC_BLOCKED')
    with pytest.raises(policy.ReviewRefused): factory()
    assert connect.call_count == boundary.verify.call_count == identity.call_count == 1
