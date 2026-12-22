import pytest
from pathlib import Path
from volscope import VolScope

@pytest.fixture(scope='module')
def vm_dump(tmp_path_factory):
    p = tmp_path_factory.mktemp('vm') / 'vm_test.raw'
    data = bytearray(0x100000)
    arts = [b'vmci.sys', b'VMTools.dll', b'vmx_svga', b'00:0C:29:AB:CD:EF', b'hv_host.exe', b'virtio_net.sys', b'VBoxGuest']
    off = 0x1000
    for a in arts:
        data[off:off + len(a)] = a
        off += len(a) + 32
    p.write_bytes(bytes(data))
    return p

def test_vm_detect_finds_artifacts(vm_dump):
    vs = VolScope()
    r = vs.run_plugin('windows.vmdetect.VmDetect', str(vm_dump))
    assert r.error is None
    labels = [row[0] for row in r.rows]
    assert 'VMware' in labels
    assert 'Hyper-V' in labels

def test_vm_detect_verdict(vm_dump):
    vs = VolScope()
    r = vs.run_plugin('windows.vmdetect.VmDetect', str(vm_dump))
    assert 'VMware' in r.metadata['verdict']

def test_vm_detect_mac_prefix(vm_dump):
    vs = VolScope()
    r = vs.run_plugin('windows.vmdetect.VmDetect', str(vm_dump))
    macs = [row for row in r.rows if row[1] == 'MAC prefix']
    assert macs and macs[0][2] == '00:0C:29'

def test_vm_detect_clean_dump(tmp_path):
    p = tmp_path / 'clean.raw'
    data = bytearray(0x100000)
    data[0x1000:0x1040] = b'ordinary host with no virtualization markers'
    p.write_bytes(bytes(data))
    vs = VolScope()
    r = vs.run_plugin('windows.vmdetect.VmDetect', str(p))
    assert r.error is None
    assert r.metadata['verdict'].startswith('Physical')
