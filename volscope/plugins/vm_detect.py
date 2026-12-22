from __future__ import annotations
import re
from typing import Any
from volscope.plugins import PluginBase, PluginMetadata, PluginResult, register_plugin
from volscope.plugins.cloud_plugins import iter_strings

# Hypervisor artifacts actually found in RAM: driver names, service keys,
# vendor strings, and VM-specific registry/ACPI markers.
VM_SIGNATURES: list[tuple[str, str, str]] = [
    ('VMware', 'vmci\\.sys|vmx_svga|VMTools\\.dll|vmwareuser|vm3dmp', 'VMware Tools drivers/services'),
    ('VirtualBox', 'VBoxMouse\\.sys|VBoxGuest|VBoxService|vboxdrv|VBoxVideo', 'VirtualBox Guest Additions'),
    ('Hyper-V', 'hv_(host|vss|vp|fcopy)|vmms\\.dll|vmwp\\.exe|hvloader|Hyper-V', 'Hyper-V integration components'),
    ('KVM/QEMU', 'virtio(q|blk|net|balloon)\\.sys|qemu-ga|KVMGUEST', 'KVM/QEMU virtio drivers'),
    ('Xen', 'xenetfilt|xenvdb|xenbus|XenServer|xennet', 'Xen PV drivers'),
    ('Parallels', 'prl_(time|mouse|video)|prltools', 'Parallels Tools'),
    ('Virtual PC', 'vpc-s3\\.sys|vpcbus|VirtualPC', 'Virtual PC devices'),
    ('Docker/Podman', 'docker\\.sock|containerd|podman|cni0|flannel\\.1|tunl0', 'container runtime in VM'),
]
MAC_PREFIXES: list[tuple[str, str]] = [
    ('00:0C:29', 'VMware MAC'), ('00:50:56', 'VMware MAC'), ('00:05:69', 'VMware MAC'),
    ('08:00:27', 'VirtualBox MAC'), ('00:15:5D', 'Hyper-V MAC'),
    ('52:54:00', 'QEMU/KVM MAC'), ('DC:3C:F8', 'Parallels MAC'),
]
REG_HINTS: list[tuple[str, str]] = [
    ('SYSTEM\\\\(CurrentControlSet|ControlSet001)\\\\(Services|Enum)\\\\(vmci|VBoxGuest|vioscsi|vmmouse)', 'VM service/driver registry key'),
    ('HARDWARE\\\\DEVICEMAP\\\\Scsi\\\\(VBox|vmware|qemu)', 'VM SCSI device'),
    ('IDENTIFYING\\\\SYSTEM\\\\MANUFACTURER\\\\(VMware|Xen|QEMU|innotek)', 'SMBIOS manufacturer'),
]

@register_plugin
class WindowsVmDetectPlugin(PluginBase):
    """Real hypervisor detection: scan RAM for VM drivers, registry keys, MACs."""
    metadata = PluginMetadata(name='windows.vmdetect.VmDetect', description='Detect virtualization artifacts (VMware/Hyper-V/VBox/KVM/Xen) resident in memory: drivers, registry keys, MAC prefixes.', category='system', os_filter='windows', tags=['vm', 'virtualization', 'sandbox'], severity='info')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Hypervisor', 'Indicator', 'Value', 'Offset', 'Source']
        rows: list[list[Any]] = []
        counts: dict[str, int] = {}
        for label, rx in [(l, re.compile(r, re.IGNORECASE)) for l, r, _ in VM_SIGNATURES]:
            for offset, s in iter_strings(self.parser):
                m = rx.search(s)
                if not m:
                    continue
                counts[label] = counts.get(label, 0) + 1
                if counts[label] > 8:
                    continue
                rows.append([label, 'driver/service string', m.group(0)[:80], hex(offset), 'strings'])
        for label, rx in [(l, re.compile(r, re.IGNORECASE)) for l, r in REG_HINTS]:
            for offset, s in iter_strings(self.parser):
                m = rx.search(s)
                if not m:
                    continue
                counts.setdefault(label, 0)
                if counts[label] > 8:
                    continue
                counts[label] = counts.get(label, 0) + 1
                rows.append([label.split('\\')[0], 'registry key', m.group(0)[:120], hex(offset), 'strings'])
        for prefix, label in MAC_PREFIXES:
            rx = re.compile(re.escape(prefix))
            for offset, s in iter_strings(self.parser):
                m = rx.search(s)
                if not m:
                    continue
                if counts.get(label, 0) >= 4:
                    continue
                counts[label] = counts.get(label, 0) + 1
                rows.append([label.replace(' MAC', ''), 'MAC prefix', prefix, hex(offset), 'strings'])
        # verdict: the VM with the most hits
        verdict = 'Physical (no VM artifacts)' if not counts else f'Likely {max(counts, key=counts.get)} ({max(counts.values())} artifacts)'
        result.rows = rows
        result.metadata['artifact_counts'] = counts
        result.metadata['verdict'] = verdict
        return result
