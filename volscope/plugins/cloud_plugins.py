from __future__ import annotations
import logging
import re
from typing import Any, Iterator
from volscope.plugins import PluginBase, PluginMetadata, PluginResult, register_plugin
logger = logging.getLogger('volscope.plugins.cloud')

ASCII = re.compile(rb'[ -~]{6,}')
UTF16 = re.compile(rb'(?:[ -~]\x00){6,}')

def iter_strings(parser: Any, chunk: int=4194304) -> Iterator[tuple[int, str]]:
    """Yield (offset, string) for ASCII and UTF-16LE printable strings in the dump."""
    size = parser.info.size
    max_phys = getattr(parser.info, 'max_physical', 0) or size
    pos = 0
    while pos < max_phys:
        end = min(pos + chunk, max_phys)
        data = parser.read(pos, end - pos)
        for m in ASCII.finditer(data):
            yield pos + m.start(), m.group().decode('ascii', errors='replace')
        for m in UTF16.finditer(data):
            yield pos + m.start(), m.group().decode('utf-16-le', errors='replace')
        if end >= max_phys:
            break
        pos = end

class CloudContainerPluginBase(PluginBase):
    """Base: shared string scan + finding collection with dedup."""

    def _scan_patterns(self, patterns: list[tuple[str, str, str, str]], limit_per_rule: int=64) -> list[list[Any]]:
        """patterns: list of (label, regex, column-name, severity)."""
        columns = ['Artifact', 'Value', 'Offset', 'Severity', 'Details']
        rows: list[list[Any]] = []
        seen: dict[str, set[str]] = {}
        compiled = [(label, re.compile(rx, re.IGNORECASE), sev) for label, rx, _c, sev in patterns]
        for offset, s in iter_strings(self.parser):
            for label, rx, sev in compiled:
                m = rx.search(s)
                if not m:
                    continue
                value = m.group(0)
                bucket = seen.setdefault(label, set())
                if value in bucket:
                    continue
                if len(bucket) >= limit_per_rule:
                    continue
                bucket.add(value)
                rows.append([label, value, hex(offset), sev, self._detail(label, value)])
        return rows

    def _detail(self, label: str, value: str) -> str:
        return ''

def _make_metadata(name: str, description: str, severity: str, tags: list[str]) -> PluginMetadata:
    return PluginMetadata(name=name, description=description, category='cloud', os_filter=None, tags=tags, severity=severity)

@register_plugin
class WindowsCloudInstancePlugin(CloudContainerPluginBase):
    """Detect cloud instance identity + metadata service artifacts in memory."""
    metadata = _make_metadata('cloud.instance.InstanceArtifacts', 'Detect cloud instance identity (AWS EC2/GCP/Azure) and IMDS artifacts in memory.', 'info', ['cloud', 'instance', 'imds'])

    PATTERNS = [('AWS Instance ID', 'i-[0-9a-f]{8,17}'), ('AWS Account', 'AKIA[0-9A-Z]{16}'), ('AWS Region', 'us[-a-z]+-[0-9]{1}'), ('AWS ARN', 'arn:aws:iam::[0-9]{12}:.*'), ('AWS IMDS token', 'ASIA[0-9A-Z]{16}'), ('GCP Project', '[a-z][a-z0-9-]{4,28}\\.googleusercontent\\.com'), ('GCP Service Account', '[0-9]{12}-compute@developer\\.gserviceaccount\\.com'), ('Azure Subscription', '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'), ('Azure IMDS', 'metadata\\.azure\\.cloud')]

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Artifact', 'Value', 'Offset', 'Severity', 'Details']
        patterns = [(label, rx, 'Value', 'info') for label, rx in self.PATTERNS]
        result.rows = self._scan_patterns(patterns)
        result.metadata['artifacts_found'] = len(result.rows)
        return result

@register_plugin
class CloudDockerPlugin(CloudContainerPluginBase):
    """Detect Docker/container runtime artifacts and socket exposure in memory."""
    metadata = _make_metadata('cloud.docker.ContainerArtifacts', 'Detect Docker/containerd/runc runtime artifacts, socket mounts, and escaped-container indicators in memory.', 'high', ['docker', 'container', 'runtime'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Artifact', 'Value', 'Offset', 'Severity', 'Details']
        rows: list[list[Any]] = []
        patterns = [('Docker socket mounted', '/var/run/docker\\.sock'), ('Containerd socket', '/run/containerd/containerd\\.sock'), ('Runc binary path', '.*runc.*'), ('Overlay fs container', 'overlay/.*'), ('Container hostname', '[0-9a-f]{12}(-[a-z0-9]{4,}){2,}'), ('Docker registry auth', 'auth\\.docker\\.io/token'), ('K8s service account token', 'eyJhbGciOiJSUzI1NiIs[A-Za-z0-9_-]{40,}'), ('K8s api token prefix', 'Bearer [A-Za-z0-9_-]{20,}'), ('Kubelet manifest path', '/var/lib/kubelet/pods'), ('K8s config', '/etc/kubernetes/admin\\.conf')]
        patterns = [(label, rx, 'Value', 'medium' if 'token' in label.lower() else 'info') for label, rx in patterns]
        rows = self._scan_patterns(patterns)
        # classify escaped-container indicators with high severity
        for row in rows:
            if 'docker.sock' in row[1] or 'kubelet' in row[1].lower():
                row[3] = 'high'
                row[4] = 'host socket mounted in container - container escape vector'
        result.rows = rows
        result.metadata['artifacts_found'] = len(rows)
        return result

@register_plugin
class CloudK8sSecretsPlugin(CloudContainerPluginBase):
    """Detect Kubernetes secrets, tokens, and pod manifests resident in memory."""
    metadata = _make_metadata('cloud.k8s.K8sSecrets', 'Detect Kubernetes secrets, service-account tokens, and pod manifests resident in memory.', 'high', ['kubernetes', 'k8s', 'secrets', 'sa-token'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Artifact', 'Value', 'Offset', 'Severity', 'Details']
        patterns = [('K8s SA token', 'eyJhbGciOiJSUzI1NiIs[A-Za-z0-9_-]{40,}\\.[A-Za-z0-9_-]{20,}\\.[A-Za-z0-9_-]{20,}', 'Value', 'high'), ('K8s kubelet API', '10250/pods|10255/pods', 'Value', 'high'), ('K8s node name', 'node_name[=:][a-z0-9.-]{3,}', 'Value', 'info'), ('K8s pod name', 'pod_name[=:][a-z0-9-]{3,}', 'Value', 'info'), ('K8s namespace', 'namespace[=:][a-z0-9-]{2,}', 'Value', 'info'), ('K8s secret key', 'kind[=:"]*Secret[",}]', 'Value', 'medium')]
        result.rows = self._scan_patterns(patterns)
        for row in result.rows:
            if row[0] in ('K8s SA token', 'K8s kubelet API'):
                row[4] = 'service account token / kubelet API exposed in memory - lateral movement vector'
        result.metadata['artifacts_found'] = len(result.rows)
        return result
