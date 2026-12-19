"""Private child entrypoint for the guarded controller, never an operator launcher."""
from contextlib import ExitStack
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import time
import queue
import re
import threading
from uuid import uuid4

import httpx
import uvicorn

from backend.crypto.credential_protocol import strict_json
from deployment.local_demo_policy import ROOT, ROLE_DATABASE, SERVICES, FRONTEND_FAILURES, require, safe_environment, validate_plan
from deployment.local_runtime_apps import create_app, key_ids, validate_package
from deployment.local_runtime_processes import BoundaryClient, verify_binary

def frontend_cache(plan, service):
    """Open every ancestor no-follow; create a fresh private run, never prune.

    Provisioned service directory cannot be renamed by its service (parent is
    root-owned). No config/executable is loaded from another identity's cache.
    """
    require(service in {'web_admin','web_a','web_b'} and os.geteuid() > 0, 'OWNERSHIP')
    parent = Path('/var/cache')/('evote-local-'+plan['identifiers']['profile'].replace('-',''))
    path = parent/service
    fd = os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        root = os.fstat(fd)
        require(root.st_uid == 0 and not root.st_mode & 0o022, 'OWNERSHIP')
        for index, part in enumerate(path.parts[1:]):
            child = os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd); fd = child
            value = os.fstat(fd)
            if index == len(path.parts)-2:
                require(value.st_uid == os.geteuid() and value.st_gid == os.getegid()
                    and stat.S_IMODE(value.st_mode) == 0o700, 'OWNERSHIP')
            else:
                require(value.st_uid == 0 and not value.st_mode & 0o022, 'OWNERSHIP')
        name = 'run-'+uuid4().hex
        os.mkdir(name,0o700,dir_fd=fd)
        return path/name
    finally: os.close(fd)


def frontend_modules(client, origin):
    """Probe source transforms AND optimized imports; index HTTP200 is insufficient."""
    main = client.get(origin+'/src/main.tsx')
    if main.status_code != 200: return False
    imports = re.findall(r'(?:from\s*|import\s*)[\"\'](/[^\"\']+)[\"\']',main.text)
    dependencies = [path for path in imports if '/deps/' in path]
    if not dependencies: return False
    paths = ['/','/src/app.tsx','/src/styles.css',*dependencies]
    if len(paths) > 32: return False
    for path in paths:
        if path.startswith('//') or len(path) > 2048: return False
        response = client.get(origin+path)
        if response.status_code != 200: return False
    return True


def validate_configuration(config, service):
    extra = {'node','node_digest'} if service.startswith('web_') else (
        {'signer','signer_digest','election_bundle'} if service in {'ra_a','ra_b'} else (
            {'evidence_directory'} if service in {'tally','publisher'} else set()))
    require(type(config) is dict and set(config) == {'service','plan','package'}|extra and config['service'] == service, 'CONFIG')
    validate_plan(config['plan']); validate_package(service,config['package'])
    if service in {'tally','publisher'}:
        path = Path(config['evidence_directory'])
        require(path.is_absolute() and not path.resolve().is_relative_to(ROOT), 'OWNERSHIP')
        for parent in (path,*path.parents): require(not parent.is_symlink(), 'OWNERSHIP')
        status = path.stat()
        require(stat.S_ISDIR(status.st_mode), 'OWNERSHIP')
        if service == 'tally':
            require(status.st_uid == os.geteuid() and stat.S_IMODE(status.st_mode) == 0o700, 'OWNERSHIP')
        else:
            require(status.st_uid == 0 and status.st_gid == os.getegid() and stat.S_IMODE(status.st_mode) == 0o750
                and not os.access(path,os.W_OK), 'OWNERSHIP')


def web_environment(plan, service, public):
    require(service in {'web_admin','web_a','web_b'}, 'ASSET_BOUNDARY')
    targets = plan['web_targets'][service]
    env = dict(PATH='/usr/bin:/bin',LANG='C.UTF-8',HOME='/nonexistent',VITE_MANIFEST_AUTHORITY_PIN=public['manifest_signing']['pin'])
    if service == 'web_admin':
        env.update(VITE_ENABLE_ADMIN='true',VITE_ENABLE_TALLY='true',VITE_ENABLE_BOARD='true',VITE_ENABLE_PUBLICATION='true',
            ADMIN_DEMO_TARGET=targets['admin'],TALLY_DEMO_TARGET=targets['tally'],BOARD_DEMO_TARGET=targets['board'],
            PUBLICATION_DEMO_TARGET=targets['publisher'],VITE_EVIDENCE_PIN=public['evidence_signing']['pin'],
            VITE_EVIDENCE_KEY_ID=key_ids(plan)['evidence'],VITE_PUBLICATION_PIN=public['publication_signing']['pin'],
            VITE_PUBLICATION_KEY_ID=key_ids(plan)['publication'])
    else: env.update(VITE_ENABLE_VOTING='true',RA_DEMO_TARGET=targets['ra'],VOTING_DEMO_TARGET=targets['voting'])
    return env


def owns_listener(pid, port):
    """Do not accept another process's HTTP 200 as this child's readiness."""
    inodes = set()
    for path in Path('/proc',str(pid),'fd').iterdir():
        try: target = os.readlink(path)
        except FileNotFoundError: continue
        if target.startswith('socket:['): inodes.add(target[8:-1])
    for line in Path('/proc/net/tcp').read_text().splitlines()[1:]:
        fields = line.split()
        if fields[3] == '0A' and fields[1] == '0100007F:'+format(port,'04X') and fields[9] in inodes:
            return True
    return False


def web(config):
    plan,service = config['plan'],config['service']
    binary = verify_binary(config['node'],config['node_digest'])
    require(not any((ROOT/'frontend').glob('.env*')) and not any(ROOT.glob('.env*')), 'ENVIRONMENT')
    port = SERVICES[service]['port']
    try: cache = frontend_cache(plan,service)
    except Exception:
        print('REFUSED frontend_dependency_cache',flush=True)
        raise
    try:
        process = subprocess.Popen([str(binary),str(ROOT/'deployment/local_runtime_frontend.mjs'),str(cache),str(port)],cwd=ROOT/'frontend',
            env=web_environment(plan,service,config['package']['public']),stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    except OSError:
        print('REFUSED frontend_premature_process_exit',flush=True)
        raise
    events = queue.Queue(maxsize=8)
    def reader():
        for _ in range(8):
            line = process.stdout.readline(65)
            if not line: break
            if line == b'FRONTEND_LISTENING\n': events.put('listening')
            else:
                for category in FRONTEND_FAILURES:
                    if line == ('REFUSED frontend_'+category+'\n').encode(): events.put(category)
        # Unknown/oversized output is never relayed.
    threading.Thread(target=reader,daemon=True).start()
    def check_events():
        while not events.empty():
            event = events.get_nowait()
            if event != 'listening':
                error = RuntimeError('Frontend refused'); error.frontend_category = event
                raise error
        if process.poll() is not None:
            error = RuntimeError('Frontend exited'); error.frontend_category = 'premature_process_exit'
            raise error
    stopping = False
    def stop(_signum,_frame):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM,stop)
    try:
        with httpx.Client(trust_env=False,follow_redirects=False,timeout=1) as client:
            deadline = time.monotonic()+20
            while True:
                check_events()
                if stopping or time.monotonic() >= deadline:
                    error = RuntimeError('Frontend readiness'); error.frontend_category = 'readiness_timeout'
                    raise error
                try:
                    if frontend_modules(client,'http://127.0.0.1:'+str(port)): break
                except httpx.TransportError: pass
                time.sleep(0.05)
        check_events()
        try: listener_owned = owns_listener(process.pid,port)
        except OSError: listener_owned = False
        if not listener_owned:
            error = RuntimeError('Frontend listener'); error.frontend_category = 'listener_ownership'
            raise error
        print('READY',flush=True)
        while not stopping:
            check_events(); time.sleep(0.1)
        require(stopping, 'LIFECYCLE')
    except Exception as error:
        category = getattr(error,'frontend_category','module_loading')
        if category not in FRONTEND_FAILURES: category = 'module_loading'
        print('REFUSED frontend_'+category,flush=True)
        raise
    finally:
        if process.poll() is None: process.terminate()
        process.wait(timeout=15)  # Owned child, never broad process group cleanup.
        process.stdout.close()


class ReadyServer(uvicorn.Server):
    async def startup(self, sockets=None):
        await super().startup(sockets=sockets)
        require(self.started and owns_listener(os.getpid(),self.config.port), 'LIFECYCLE')
        print('READY',flush=True)


def main():
    try:
        safe_environment()
        require(sys.platform == 'linux' and os.geteuid() > 0 and len(sys.argv) == 3, 'ENVIRONMENT')
        require(not os.access('/var/run/docker.sock',os.R_OK|os.W_OK), 'OWNERSHIP')
        service,fd = sys.argv[1],int(sys.argv[2])
        require(service in SERVICES and fd > 2, 'CONFIG')
        # The broker must be an inherited Unix stream, not a selectable endpoint.
        client = BoundaryClient(fd)
        require(client.channel.family == socket.AF_UNIX and client.channel.type == socket.SOCK_STREAM, 'OWNERSHIP')
        raw = sys.stdin.buffer.readline(131073)
        require(0 < len(raw) <= 131072 and raw.endswith(b'\n'), 'CONFIG')
        config = strict_json(raw); del raw
        validate_configuration(config,service)
        if service.startswith('web_'):
            web(config); return 0
        # Uvicorn replays a captured SIGTERM after restoring the previous handler.
        # A Python exit unwinds ExitStack, closing the owned CIRCL child; the
        # default OS termination would skip Python cleanup and orphan the signer.
        def terminate(_signum,_frame): raise SystemExit(0)
        signal.signal(signal.SIGTERM,terminate)
        with ExitStack() as resources:
            resources.callback(client.channel.close)
            app = create_app(config['plan'],service,config['package'],
                {role:client.for_kind(ROLE_DATABASE[role]) for role in SERVICES[service]['roles']},resources,
                **{name:config[name] for name in ('election_bundle','signer_binary','signer_digest','evidence_directory') if name in config},
                **({'signer_binary':config['signer']} if 'signer' in config else {}))
            del config
            server = ReadyServer(uvicorn.Config(app,host='127.0.0.1',port=SERVICES[service]['port'],
                proxy_headers=False,forwarded_allow_ips='',access_log=False,log_level='critical',server_header=False))
            server.run()
        return 0
    except SystemExit as error:
        if error.code == 0: return 0
        print('REFUSED runtime',file=sys.stderr); return 2
    except BaseException:
        print('REFUSED runtime',file=sys.stderr); return 2


if __name__ == '__main__': raise SystemExit(main())
