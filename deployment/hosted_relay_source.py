"""CI-owned public worker source snapshot; never copies keys, config or state.

The hosted checkout may be under a non-traversable runner home. Do not grant
workers access to that home. They need only these three reviewed stdlib modules.
Local VM launchers do not use this adapter. No resources are adopted by name.
"""
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile
from uuid import UUID

from deployment.local_demo_policy import ROOT, require, validate_plan
from deployment.local_runtime_boundary import container_check

PARENT = Path('/run')
FILES = ('local_runtime_relay_worker.py','local_demo_policy.py','local_runtime_boundary.py')


def authorize():
    from scripts.voting_postgres_ci import require_ci
    require_ci()
    require(sys.platform == 'linux' and os.geteuid() == 0, 'OWNERSHIP')


def metadata(path): return path.lstat()


def identity(path):
    info = metadata(path)
    require(info.st_uid == 0 and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)), 'OWNERSHIP')
    require(not stat.S_ISREG(info.st_mode) or info.st_nlink == 1, 'OWNERSHIP')
    return info.st_dev,info.st_ino,stat.S_IFMT(info.st_mode)


class HostedRelaySource:
    @classmethod
    def create(cls, plan):
        with container_check('relay_source_snapshot'):
            authorize(); validate_plan(plan)
            for parent in (PARENT,*PARENT.parents):
                info = metadata(parent)
                require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                    and not info.st_mode & 0o022 and info.st_mode & 0o005 == 0o005, 'OWNERSHIP')
            contents = {}
            for name in FILES:
                source = ROOT/'deployment'/name
                require(not source.is_symlink() and stat.S_ISREG(source.lstat().st_mode), 'SOURCE')
                contents[name] = source.read_bytes()
                require(len(contents[name]) <= 2_000_000, 'SOURCE')
            validate_plan(plan)
            root = Path(tempfile.mkdtemp(prefix='evote-relay-code-'+UUID(plan['identifiers']['profile']).hex+'-',dir=PARENT))
            result = cls(root)
            try:
                folder = root/'deployment'; folder.mkdir(mode=0o700); result.records[folder] = identity(folder)
                for name,raw in contents.items():
                    path = folder/name
                    fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                    with os.fdopen(fd,'wb') as stream:
                        result.records[path] = identity(path)
                        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
                    os.chmod(path,0o444); result.digests[path] = hashlib.sha256(raw).digest()
                os.chmod(folder,0o555); os.chmod(root,0o555)
                result.sealed = True; result.verify()
                return result
            except BaseException:
                result._remove()  # Exact creation identities only; no recursive deletion.
                raise

    def __init__(self, root):
        self.root,self.records,self.digests,self.closed,self.sealed = root,{root:identity(root)},{},False,False

    def _ownership(self):
        authorize()
        require(not self.closed and self.root.parent == PARENT, 'OWNERSHIP')
        for path,expected in self.records.items():
            require(identity(path) == expected, 'OWNERSHIP')
            if stat.S_ISDIR(metadata(path).st_mode):
                require(set(path.iterdir()) == {p for p in self.records if p != path and p.parent == path}, 'OWNERSHIP')

    def verify(self):
        with container_check('relay_source_snapshot'):
            self._ownership()
            require(self.sealed and set(self.digests) == {self.root/'deployment'/name for name in FILES}, 'SOURCE')
            for path in self.records:
                require(stat.S_IMODE(metadata(path).st_mode) == (0o555 if path not in self.digests else 0o444), 'OWNERSHIP')
            for path,digest in self.digests.items(): require(hashlib.sha256(path.read_bytes()).digest() == digest, 'SOURCE')

    def _remove(self):
        self._ownership()
        # All entries were exclusively created here, are root-owned and have
        # matching device/inode/type. Unknown files or hard links refuse cleanup.
        for path in self.records:
            if stat.S_ISDIR(metadata(path).st_mode): os.chmod(path,0o700)
        for path in reversed(tuple(self.records)):
            if stat.S_ISDIR(metadata(path).st_mode): path.rmdir()
            else: path.unlink()
        self.closed = True

    def close(self):
        if self.closed: return
        with container_check('relay_source_snapshot'):
            if self.sealed: self.verify()
            self._remove()
