"""Stdlib-only private relay child. Never accepts a destination from CLI/HTTP."""
import asyncio
import json
import os
from pathlib import Path
import signal
import socket
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))


def boot_category(error, policy_type=()):
    if isinstance(error,policy_type): return 'policy_error'
    if isinstance(error,PermissionError): return 'permission_error'
    if isinstance(error,FileNotFoundError): return 'file_error'
    if isinstance(error,ImportError): return 'import_error'
    if isinstance(error,OSError): return 'os_error'
    return 'bootstrap_error'


try:
    from deployment.local_demo_policy import require, uuid4_string, ReviewRefused, WORKER_BOOT_PREDICATES
    from deployment.local_runtime_boundary import Endpoint, container_check
except BaseException as error:
    # Imports happen before main; disclose no paths, module names or traceback.
    print('REFUSED relay relay_worker_import '+boot_category(error),flush=True)
    raise SystemExit(2) from None


def validate_listener(listener, kind):
    require(kind in {'ra','voting'} and listener.family == socket.AF_INET and listener.type == socket.SOCK_STREAM
        and listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN) == 1
        and listener.getsockname() == ('127.0.0.1',55432 if kind == 'ra' else 55433), 'OWNERSHIP')


class Lease:
    def __init__(self, reader, writer):
        self.reader,self.writer,self.lock,self.failed = reader,writer,asyncio.Lock(),False
    async def check(self):
        async with self.lock:
            require(not self.failed, 'OWNERSHIP')
            try:
                self.writer.write(b'CHECK\n'); await asyncio.wait_for(self.writer.drain(),15)
                require(await asyncio.wait_for(self.reader.readline(),15) == b'OK\n', 'OWNERSHIP')
            except BaseException:
                # A timed-out response must never become consent for another
                # connection. There is no retry on this private channel.
                self.failed = True; self.writer.close(); raise


async def pump(reader, writer):
    while True:
        data = await asyncio.wait_for(reader.read(65536),45)
        if not data:
            if writer.can_write_eof(): writer.write_eof(); await writer.drain()
            return
        writer.write(data); await asyncio.wait_for(writer.drain(),15)


async def serve(listener, control, endpoint):
    reader,writer = await asyncio.open_connection(sock=control,limit=16)
    lease = Lease(reader,writer); active = set(); writers = set(); stopped = asyncio.Event()
    async def forward(incoming, outgoing):
        task = asyncio.current_task()
        if len(active) >= 32: outgoing.close(); return
        active.add(task); writers.add(outgoing); remote = None
        try:
            await lease.check()  # No byte forwarded before fresh controller consent.
            upstream,remote = await asyncio.wait_for(asyncio.open_connection(endpoint.address,5432,family=socket.AF_INET),5)
            require(remote.get_extra_info('peername') == (endpoint.address,5432), 'IDENTITY')
            writers.add(remote)
            pair = [asyncio.create_task(pump(incoming,remote)),asyncio.create_task(pump(upstream,outgoing))]
            try: await asyncio.wait_for(asyncio.gather(*pair),300)
            finally:
                for work in pair: work.cancel()
                await asyncio.gather(*pair,return_exceptions=True)
        except (Exception,asyncio.CancelledError):
            if lease.failed: stopped.set()  # Also close every existing stream.
        finally:
            for stream in (remote,outgoing):
                if stream is not None: writers.discard(stream); stream.close()
            active.discard(task)
    async def watchdog():
        try:
            while True:
                await lease.check(); await asyncio.sleep(2)
        except Exception: stopped.set()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM,stopped.set)
    server = heartbeat = None
    try:
        with container_check('relay_worker_lease'): await lease.check()
        with container_check('relay_worker_serve'):
            server = await asyncio.start_server(forward,sock=listener,limit=65536)
        heartbeat = asyncio.create_task(watchdog())
        print('READY',flush=True)
        await stopped.wait()
    finally:
        if server is not None: server.close(); await server.wait_closed()
        if heartbeat is not None: heartbeat.cancel(); await asyncio.gather(heartbeat,return_exceptions=True)
        for stream in tuple(writers): stream.close()
        for task in tuple(active): task.cancel()
        await asyncio.gather(*tuple(active),return_exceptions=True)
        writer.close()
        try: await writer.wait_closed()
        except Exception: pass


def main():
    try:
        with container_check('relay_worker_environment'):
            require(sys.platform == 'linux' and os.geteuid() > 0 and len(sys.argv) == 3, 'ENVIRONMENT')
        with container_check('relay_worker_docker_access'):
            require(not os.access('/var/run/docker.sock',os.R_OK|os.W_OK), 'OWNERSHIP')
        with container_check('relay_worker_config'):
            listen_fd,control_fd = map(int,sys.argv[1:]); require(listen_fd > 2 and control_fd > 2 and listen_fd != control_fd)
            raw = sys.stdin.buffer.readline(32769); require(0 < len(raw) <= 32768 and raw.endswith(b'\n'))
            def unique(pairs):
                result = {}
                for key,value in pairs:
                    require(key not in result); result[key] = value
                return result
            cfg = json.loads(raw,object_pairs_hook=unique)
            require(set(cfg) == {'profile','kind','endpoint','parent_pid','parent_uid','boot','inode'})
            require(type(cfg['parent_uid']) is int and cfg['parent_uid'] == 0
                and type(cfg['parent_pid']) is int and cfg['parent_pid'] > 1, 'OWNERSHIP')
            uuid4_string(cfg['profile']); uuid4_string(cfg['boot'])
        with container_check('relay_worker_config'):
            endpoint = Endpoint(**cfg['endpoint']).validate(); require(endpoint.kind == cfg['kind'])
        with container_check('relay_worker_boot'):
            require(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == cfg['boot'], 'OWNERSHIP')
        with container_check('relay_worker_listener'):
            listener,control = socket.socket(fileno=listen_fd),socket.socket(fileno=control_fd)
            validate_listener(listener,cfg['kind'])
            require(os.fstat(listener.fileno()).st_ino == cfg['inode'] and control.family == socket.AF_UNIX, 'OWNERSHIP')
        with container_check('relay_worker_parent'):
            pid,uid,_gid = struct.unpack('3i',control.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            require(pid == cfg['parent_pid'] == os.getppid() and uid == cfg['parent_uid'], 'OWNERSHIP')
        del raw,cfg
        with container_check('relay_worker_serve'): asyncio.run(serve(listener,control,endpoint))
        return 0
    except BaseException as error:
        predicate = getattr(error,'container_predicate',None)
        if not isinstance(predicate,str) or predicate not in WORKER_BOOT_PREDICATES: predicate = 'relay_worker_bootstrap'
        print('REFUSED relay '+predicate+' '+boot_category(error,ReviewRefused),flush=True)
        return 2


if __name__ == '__main__': raise SystemExit(main())
