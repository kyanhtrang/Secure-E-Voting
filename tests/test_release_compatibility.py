"""Exact-path release correction. Path permission is NOT content approval."""
from copy import deepcopy
from pathlib import Path
import io
import subprocess
import tarfile
import os
import sys

import pytest
from deployment import local_runtime_transition as t
from deployment.local_demo_policy import ReviewRefused,ROOT

ADDITIONAL={'.github/workflows/guarded-full-election-e2e.yml',
    'scripts/guarded_full_election_e2e.py','scripts/guarded_election_services.py',
    'scripts/guarded_release_integration.py','tests/test_release_compatibility.py'}
REVIEWED=t.SOURCE_CHANGES-ADDITIONAL


@pytest.fixture(scope='module')
def manifests():
    historical=os.environ.get('EVOTE_TRANSITION_OLD_SOURCE')
    if historical:
        files=t.identity(Path(historical),'489af915698a0a2bd82c29ce836cd6f76ef383c6')['files']
    else:
        raw=subprocess.run(['git','archive','489af915698a0a2bd82c29ce836cd6f76ef383c6'],cwd=ROOT,capture_output=True,check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            files={member.name:t.digest(archive.extractfile(member).read()) for member in archive if member.isfile()}
    old={'files':files}
    def candidate(paths):
        result=deepcopy(old)
        for name in paths: result['files'][name]=t.digest((ROOT/name).read_bytes())
        return result
    final=candidate(t.SOURCE_CHANGES)
    if historical:
        actual=t.identity(Path(os.environ['EVOTE_TRANSITION_NEW_SOURCE']),'a'*40)
        assert actual['files']==final['files']
    return old,candidate(REVIEWED),final


def test_actual_historical_to_reviewed_and_final_inventory(manifests):
    assert len(REVIEWED)==13 and len(ADDITIONAL)==5
    old,reviewed,final=manifests
    t.release_changes(old,reviewed); t.release_changes(old,final)
    assert all(not any(character in path for character in '*?\\') and '..' not in Path(path).parts for path in t.SOURCE_CHANGES)


def test_original_in_memory_blocker_then_exact_correction(manifests,monkeypatch):
    old,_,final=manifests
    with monkeypatch.context() as scope:
        scope.setattr(t,'SOURCE_CHANGES',REVIEWED)
        with pytest.raises(ReviewRefused): t.release_changes(old,final)
    t.release_changes(old,final)


@pytest.mark.parametrize('name',['.github/workflows/unrelated.yml','tests/unrelated.py',
    'backend/admin/service.py','./scripts/guarded_release_integration.py',
    'scripts/../scripts/guarded_release_integration.py',
    'scripts//guarded_release_integration.py','scripts\\guarded_release_integration.py'])
def test_unapproved_and_noncanonical_changes_rejected(manifests,name):
    old,_,final=manifests; changed=deepcopy(final); changed['files'][name]='0'*64
    with pytest.raises(ReviewRefused): t.release_changes(old,changed)


@pytest.mark.skipif(sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()!=0
    or not os.environ.get('EVOTE_TRANSITION_NEW_SOURCE'),reason='Explicit clean Linux export required')
def test_permitted_path_does_not_approve_unreviewed_content():
    root=Path(os.environ['EVOTE_TRANSITION_NEW_SOURCE'])
    release=t.identity(root,'a'*40)
    forged=deepcopy(release); forged['files']['scripts/guarded_release_integration.py']='0'*64
    # Reject before any selected-release code runs, despite allowed path.
    with pytest.raises(ReviewRefused): t.probe(forged,Path(sys.executable),'build',identifiers={})
