import subprocess
import sys
from pathlib import Path
import pytest

def _make_cloud_dump(path: Path) -> None:
    data = bytearray(0x100000)
    artifacts = [b'i-0abc123def456789', b'AKIAIOSFODNN7EXAMPLE', b'arn:aws:iam::123456789012:role/Admin', b'123456789012-compute@developer.gserviceaccount.com', b'/var/run/docker.sock', b'eyJhbGciOiJSUzI1NiIsImtpZCI6Imtle' + b'A' * 30, b'kind: Secret', b'/var/lib/kubelet/pods/abc123', b'namespace=kube-system', b'overlay/8f2a', b'innocent string with no artifacts']
    off = 0x1000
    for a in artifacts:
        data[off:off + len(a)] = a
        off += len(a) + 32
    path.write_bytes(bytes(data))

@pytest.fixture(scope='module')
def cloud_dump(tmp_path_factory):
    p = tmp_path_factory.mktemp('cloud') / 'cloud_test.raw'
    _make_cloud_dump(p)
    return p

def _run_plugin(name: str, dump: Path):
    from volscope import VolScope
    vs = VolScope()
    return vs.run_plugin(name, str(dump))

def test_cloud_instance_artifacts(cloud_dump):
    r = _run_plugin('cloud.instance.InstanceArtifacts', cloud_dump)
    assert r.error is None
    labels = [row[0] for row in r.rows]
    assert 'AWS Instance ID' in labels
    values = [row[1] for row in r.rows]
    assert any((v.startswith('i-0abc123') for v in values))
    assert any((v.startswith('AKIA') for v in values))
    assert any((v.startswith('arn:aws:iam::') for v in values))

def test_cloud_docker_escape_vector(cloud_dump):
    r = _run_plugin('cloud.docker.ContainerArtifacts', cloud_dump)
    assert r.error is None
    docker_rows = [row for row in r.rows if row[0] == 'Docker socket mounted']
    assert docker_rows and docker_rows[0][3] == 'high'
    assert 'escape' in docker_rows[0][4].lower()

def test_cloud_docker_sa_token(cloud_dump):
    r = _run_plugin('cloud.docker.ContainerArtifacts', cloud_dump)
    sa = [row for row in r.rows if row[0] == 'K8s service account token']
    assert sa and sa[0][1].startswith('eyJhbGciOiJSUzI1NiIs')

def test_cloud_k8s_secrets(cloud_dump):
    r = _run_plugin('cloud.k8s.K8sSecrets', cloud_dump)
    assert r.error is None
    labels = [row[0] for row in r.rows]
    assert 'K8s namespace' in labels

def test_cloud_plugins_registered():
    from volscope import VolScope
    vs = VolScope()
    plugins = vs.list_plugins()
    for name in ('cloud.instance.InstanceArtifacts', 'cloud.docker.ContainerArtifacts', 'cloud.k8s.K8sSecrets'):
        assert name in plugins, f'{name} not registered'

def test_cloud_no_false_positives(tmp_path):
    p = tmp_path / 'clean.raw'
    data = bytearray(0x100000)
    data[0x1000:0x1030] = b'totally ordinary string no cloud here'
    p.write_bytes(bytes(data))
    r = _run_plugin('cloud.instance.InstanceArtifacts', p)
    assert r.error is None
    assert len(r.rows) == 0

def test_cloud_offsets_present(cloud_dump):
    r = _run_plugin('cloud.instance.InstanceArtifacts', cloud_dump)
    for row in r.rows:
        assert row[2].startswith('0x')
        assert int(row[2], 16) >= 0x1000
