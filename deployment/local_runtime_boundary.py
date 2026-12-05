"""Live guest/container evidence and pinned SSH command construction.

An approval is a human-reviewed public contract, not an attestation. The VM's
hypervisor/Windows share and forwarding configuration still requires independent
host inspection. Guest checks do not pretend to prove an uncompromised host.
"""
from dataclasses import dataclass
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from deployment.local_demo_policy import (
    ReviewRefused, database_spec, fingerprint, labels, require, safe_environment,
    validate_container, validate_network, validate_plan, validate_volume, CONTAINER_POLICY_PREDICATES, TRANSPORT_PREDICATES,
)

WAIT = 'while [ ! -s /run/evote-secrets/bootstrap-password ]; do sleep 0.05; done; exec /usr/local/bin/docker-entrypoint.sh "$@"'
PG_COMMAND = ['-ec',WAIT,'guarded-local','postgres','-c','password_encryption=scram-sha-256',
    '-c','log_statement=none','-c','log_min_error_statement=panic','-c','log_parameter_max_length=0',
    '-c','log_parameter_max_length_on_error=0','-c','max_connections=80']
DOCKER_PREFIX = ['/usr/bin/docker','--config','/run/evote-no-docker-credentials','--host','unix:///var/run/docker.sock']
CONTAINER_PREDICATES = frozenset({
    'image_pull','network_create','volume_create','container_start','secret_injection',
    'container_inspect','running_state','entrypoint','image_identity','ownership_labels',
    'environment_overrides','persistent_mount','secret_tmpfs','secret_filesystem',
    'secret_file_ready','container_policy','container_stopped_ports','volume_identity','network_identity',
}) | CONTAINER_POLICY_PREDICATES | TRANSPORT_PREDICATES


@dataclass(frozen=True)
class Endpoint:
    kind: str
    container_id: str
    network_id: str
    endpoint_id: str
    address: str
    subnet: str
    gateway: str
    started_at: str
    container_pid: int

    def validate(self):
        with container_check('relay_endpoint'):
            require(self.kind in {'ra','voting'}, 'IDENTITY')
            for value in (self.container_id,self.network_id,self.endpoint_id):
                require(isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) is not None, 'IDENTITY')
            net = ipaddress.IPv4Network(self.subnet,strict=True)
            ip, gateway = ipaddress.IPv4Address(self.address),ipaddress.IPv4Address(self.gateway)
            require(any(net.subnet_of(ipaddress.IPv4Network(block)) for block in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
                and ip in net and gateway in net and ip not in {net.network_address,net.broadcast_address,gateway}
                and gateway not in {net.network_address,net.broadcast_address}, 'IDENTITY')
            require(str(ip) == self.address and str(gateway) == self.gateway and str(net) == self.subnet, 'IDENTITY')
            require(type(self.container_pid) is int and self.container_pid > 1 and isinstance(self.started_at,str)
                and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z',self.started_at), 'IDENTITY')
            return self


@contextmanager
def container_check(identifier):
    """Annotate only with fixed identifiers; preserve the original failure."""
    require(identifier in CONTAINER_PREDICATES, 'CONFIG')
    try: yield
    except Exception as error:
        existing = getattr(error,'container_predicate',None)
        if not isinstance(existing,str) or existing not in CONTAINER_PREDICATES:
            error.container_predicate = identifier
        raise


@dataclass(frozen=True)
class Approval:
    plan_digest: str
    machine_id: str
    product_uuid: str
    boot_id: str
    host_review: str

    def check(self, plan):
        validate_plan(plan)
        require(self.plan_digest == fingerprint(plan) and self.host_review ==
            'APPROVED dedicated VM; no shares; no host DB forwarding; dedicated pinned SSH', 'APPROVAL_REQUIRED')
        require(re.fullmatch('[0-9a-f]{32}', self.machine_id) is not None, 'IDENTITY')
        for value in (self.product_uuid,self.boot_id):
            require(re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',value) is not None, 'IDENTITY')


def command(argv, *, timeout=10):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
        env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','HOME':'/nonexistent'}, check=False)
    require(result.returncode == 0 and len(result.stdout) <= 2_000_000, 'OWNERSHIP')
    return result.stdout


def verify_vm(plan, approval):
    approval.check(plan); safe_environment()
    require(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'ENVIRONMENT')
    release = dict(line.split('=',1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
    require(release.get('ID','').strip('"') == 'ubuntu' and release.get('VERSION_ID','').strip('"') == '24.04', 'ENVIRONMENT')
    require(Path('/etc/machine-id').read_text().strip() == approval.machine_id
        and Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower() == approval.product_uuid
        and Path('/proc/sys/kernel/random/boot_id').read_text().strip() == approval.boot_id, 'IDENTITY')
    require(command(['/usr/bin/systemd-detect-virt','--vm']).strip() in {b'kvm',b'microsoft',b'oracle',b'vmware'}, 'ENVIRONMENT')
    # Reject observed host shares and namespaces that would invalidate inspection.
    mounts = Path('/proc/self/mountinfo').read_text().splitlines()
    forbidden = {'9p','virtiofs','vboxsf','fuse.vmhgfs-fuse','cifs','nfs','nfs4'}
    filesystems = [line.split(' - ',1)[1].split()[0] for line in mounts]
    require(not any(fs in forbidden or fs.startswith('fuse.') for fs in filesystems), 'OWNERSHIP')
    require(os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'), 'OWNERSHIP')
    # Only SSH may listen on a non-loopback interface. Unknown forwards/listeners
    # fail closed, rather than inferring safety from proposed JSON booleans.
    allowed = {22,55432,55433,5173,5174,5175,8000,8001,8002,8003,8005,8006,8007}
    for name in ('tcp','tcp6'):
        for line in Path('/proc/net/'+name).read_text().splitlines()[1:]:
            fields = line.split()
            if fields[3] != '0A': continue
            address, port = fields[1].split(':'); port = int(port,16)
            require(port in allowed, 'OWNERSHIP')
            require(port == 22 or address in {'0100007F','00000000000000000000000001000000'}, 'OWNERSHIP')


class OwnedContainers:
    """Controller only: raw Docker evidence, no caller-supplied projections.

    IDs are recorded at *creation* in the separately approved setup phase. A
    container with merely the right name/label is insufficient on restart.
    """
    def __init__(self, plan, approval, created_ids):
        approval.check(plan)
        require(set(created_ids) == {'ra','voting'}, 'OWNERSHIP')
        self.plan, self.approval, self.ids = plan, approval, dict(created_ids)
        for value in self.ids.values(): require(re.fullmatch('[0-9a-f]{64}',value) is not None, 'OWNERSHIP')

    def inspect(self, *args):
        require(not Path('/run/evote-no-docker-credentials').exists(), 'ENVIRONMENT')
        raw = command(DOCKER_PREFIX+['inspect',*args])
        value = json.loads(raw)
        require(type(value) is list and len(value) == 1 and type(value[0]) is dict, 'OWNERSHIP')
        return value[0]

    def verify_secret_storage(self, identifier):
        """Read only mount/permission metadata, NEVER the secret file contents.

        --tmpfs is HostConfig.Tmpfs, separate from --mount's MountPoints/Mounts
        in Moby. Check the effective mount in the container's own namespace too.
        """
        with container_check('secret_filesystem'):
            raw = command(DOCKER_PREFIX+['exec',identifier,'/bin/cat','/proc/self/mountinfo'])
            entries = []
            for line in raw.decode('ascii').splitlines():
                before,after = line.split(' - ',1)
                fields,filesystem = before.split(),after.split()
                if fields[4] == '/run/evote-secrets': entries.append((fields,filesystem))
            require(len(entries) == 1 and entries[0][1][0] == 'tmpfs'
                and {'rw','noexec','nosuid','nodev'} <= set(entries[0][0][5].split(',')), 'OWNERSHIP')
        with container_check('secret_file_ready'):
            directory = command(DOCKER_PREFIX+['exec',identifier,'/usr/bin/stat','-c','%F|%a','--','/run/evote-secrets'])
            require(directory.strip() == b'directory|755', 'OWNERSHIP')
            metadata = command(DOCKER_PREFIX+['exec',identifier,'/usr/bin/stat','-c','%F|%a|%U|%G|%h|%s',
                '--','/run/evote-secrets/bootstrap-password']).decode('ascii').strip().split('|')
            require(len(metadata) == 6 and metadata[:5] == ['regular file','600','postgres','postgres','1']
                and metadata[5].isdigit() and 48 <= int(metadata[5]) <= 131072, 'OWNERSHIP')

    def _verified_container(self, kind, *, running=True):
        """Also used explicitly by hosted tests; does NOT assert VM validation."""
        spec = database_spec(self.plan,kind)
        with container_check('container_inspect'):
            actual = self.inspect(self.ids[kind])
        with container_check('running_state'):
            require(actual['State']['Running'] is running and not actual['HostConfig'].get('Binds')
                and not actual['HostConfig'].get('CapAdd') and not actual['HostConfig'].get('Devices'), 'OWNERSHIP')
        with container_check('entrypoint'):
            require(actual['Config']['Entrypoint'] == ['/bin/sh'] and actual['Config']['Cmd'] == PG_COMMAND, 'OWNERSHIP')
        with container_check('image_identity'):
            image = self.inspect('--type=image',self.plan['postgres_image'])
            require(actual['Image'] == image['Id'], 'OWNERSHIP')
        with container_check('ownership_labels'):
            expected_labels = dict(image['Config'].get('Labels') or {})
            expected_labels.update(labels(self.plan,kind))
            require(actual['Config']['Labels'] == expected_labels, 'OWNERSHIP')
        with container_check('environment_overrides'):
            defaults = dict(item.split('=',1) for item in image['Config']['Env'])
            env = actual['Config']['Env']
            require(len(env) == len({item.split('=',1)[0] for item in env}), 'OWNERSHIP')
            overrides = [item for item in env if defaults.get(item.split('=',1)[0]) != item.split('=',1)[1]]
            require(all(any(item == key+'='+value for item in env) or any(item.startswith(key+'=') for item in overrides)
                for key,value in defaults.items()), 'OWNERSHIP')
            expected_env = ['POSTGRES_PASSWORD_FILE=/run/evote-secrets/bootstrap-password',
                'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=peer']
            require(len(overrides) == len(expected_env) and set(overrides) == set(expected_env), 'OWNERSHIP')
        with container_check('persistent_mount'):
            # --mount volume is in Mounts; legacy --tmpfs is NOT a second entry.
            # Retain every entry: no filtering that could hide extra/bind mounts.
            mounts = actual['Mounts']
            require(type(mounts) is list and len(mounts) == 1, 'OWNERSHIP')
            data = [{k:m[k] for k in ('Type','Name','Destination','RW')} for m in mounts]
            require(data == [dict(Type='volume',Name=spec['volume'],Destination='/var/lib/postgresql',RW=True)], 'OWNERSHIP')
        with container_check('secret_tmpfs'):
            require(len(actual['HostConfig'].get('Tmpfs',{})) == 1
                and set(actual['HostConfig']['Tmpfs']) == {'/run/evote-secrets'}, 'OWNERSHIP')
            require(set(actual['HostConfig']['Tmpfs']['/run/evote-secrets'].split(',')) ==
                {'rw','noexec','nosuid','nodev','mode=0755'}, 'OWNERSHIP')
        observed = dict(actual,Config=dict(actual['Config'],Env=expected_env,Labels=labels(self.plan,kind)),Mounts=data)
        with container_check('container_policy'):
            if not running:
                # Stopped metadata is not live filesystem/port evidence.
                with container_check('container_stopped_ports'):
                    require(actual['NetworkSettings']['Ports'] in ({},{'5432/tcp':None}), 'OWNERSHIP')
            validate_container(self.plan,kind,self.ids[kind],observed)
        with container_check('volume_identity'):
            validate_volume(self.plan,kind,self.inspect('--type=volume',spec['volume']))
        with container_check('network_identity'):
            network = self.inspect('--type=network',self.plan['network'])
            validate_network(self.plan,{k:network[k] for k in ('Name','Driver','Internal','Labels')})
            require(set(actual['NetworkSettings']['Networks']) == {self.plan['network']}, 'OWNERSHIP')
        # Only exec metadata probes after ALL identity/isolation guards pass.
        if running: self.verify_secret_storage(self.ids[kind])
        return actual,network

    def verify_container(self, kind, *, running=True):
        self._verified_container(kind,running=running)
        spec = database_spec(self.plan,kind)
        return hashlib.sha256((self.ids[kind]+spec['marker']).encode()).hexdigest()

    def endpoint(self, kind):
        """Current owned endpoint, never an operator-supplied address or DNS name."""
        actual,network = self._verified_container(kind)
        with container_check('relay_network'):
            require(network.get('EnableIPv6') is False and network['IPAM']['Driver'] == 'default'
                and len(network['IPAM']['Config']) == 1 and set(network['Containers']) <= set(self.ids.values()), 'OWNERSHIP')
            ipam = network['IPAM']['Config'][0]
            attached = actual['NetworkSettings']['Networks'][self.plan['network']]
            peer = network['Containers'][self.ids[kind]]
            require(attached['NetworkID'] == network['Id'] and peer['EndpointID'] == attached['EndpointID']
                and peer['Name'] == database_spec(self.plan,kind)['container'] and not peer.get('IPv6Address'), 'OWNERSHIP')
            interface = ipaddress.IPv4Interface(peer['IPv4Address'])
            require(str(interface.ip) == attached['IPAddress'] and str(interface.network) == ipam['Subnet']
                # Moby intentionally does not SetGateway for internal bridges.
                # IPAM still identifies the host bridge address; it is not a
                # container default route or a permitted relay destination.
                and attached['IPPrefixLen'] == interface.network.prefixlen and attached['Gateway'] == '', 'IDENTITY')
            endpoint = Endpoint(kind,self.ids[kind],network['Id'],attached['EndpointID'],attached['IPAddress'],
                ipam['Subnet'],ipam['Gateway'],actual['State']['StartedAt'],actual['State']['Pid']).validate()
            # Bind the network observation to a second fresh container observation.
            current = self.inspect(self.ids[kind])
            require(current['Id'] == actual['Id'] and current['State'] == actual['State']
                and current['NetworkSettings']['Networks'] == actual['NetworkSettings']['Networks'], 'IDENTITY')
            return endpoint

    def verify(self, kind):
        verify_vm(self.plan,self.approval)
        return self.verify_container(kind)


def ssh_arguments(executable, host, user, identity_file, known_hosts_file):
    """Windows-side argv only. Does not read a private key or start SSH.

    Independently inspect/pin known_hosts before invoking this command. There is
    deliberately no password, arbitrary forward, SSH config or personal agent.
    """
    require(re.fullmatch('[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?',host) is not None
        and re.fullmatch('[a-z][a-z0-9_-]{0,31}',user) is not None, 'CONFIG')
    for path in (executable,identity_file,known_hosts_file):
        require(Path(path).is_absolute(), 'CONFIG')
    return [str(executable),'-F','none','-N','-T','-i',str(identity_file),
        '-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','ForwardAgent=no',
        '-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(known_hosts_file),
        '-o','GlobalKnownHostsFile=none','-o','ExitOnForwardFailure=yes','-o','ClearAllForwardings=no',
        '-o','PermitLocalCommand=no','-o','ProxyCommand=none','-o','ProxyJump=none',
        '-L','127.0.0.1:5173:127.0.0.1:5173','-L','127.0.0.1:5174:127.0.0.1:5174',
        '-L','127.0.0.1:5175:127.0.0.1:5175',user+'@'+host]
