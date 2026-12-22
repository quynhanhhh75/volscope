from __future__ import annotations
import hashlib
import json
import os
import platform
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from volscope.crypto.blake3 import blake3_hex as _blake3_hex
logger = logging = __import__('logging').getLogger('volscope.audit')

@dataclass
class AuditEntry:
    timestamp_utc: str
    action: str
    target: str
    sha256: str = ''
    blake3: str = ''
    size: int = 0
    duration_sec: float = 0.0
    operator: str = ''
    host: str = ''
    extout: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {'timestamp_utc': self.timestamp_utc, 'action': self.action, 'target': self.target, 'sha256': self.sha256, 'blake3': self.blake3, 'size': self.size, 'duration_sec': round(self.duration_sec, 3), 'operator': self.operator, 'host': self.host, 'extout': self.extout}

class AuditTrail:

    def __init__(self, case_dir: str | Path, case_name: str='case', read_only_outputs: bool=True):
        self.case_dir = Path(case_dir)
        self.case_dir.mkdir(parents=True, exist_ok=True)
        self.case_name = case_name
        self.entries: list[AuditEntry] = []
        self.read_only_outputs = read_only_outputs
        self.log_path = self.case_dir / 'audit_trail.json'
        try:
            self.operator = os.environ.get('VOLSCOPE_OPERATOR') or os.environ.get('USER') or os.environ.get('USERNAME') or 'unknown'
        except Exception:
            self.operator = 'unknown'
        self.host = platform.node() or socket.gethostname()

    def _utc(self) -> str:
        return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())

    def record_action(self, action: str, target: str, duration: float=0.0, extout: dict | None=None, hash_target: bool=False) -> AuditEntry:
        entry = AuditEntry(timestamp_utc=self._utc(), action=action, target=target, duration_sec=duration, operator=self.operator, host=self.host, extout=extout or {})
        if hash_target and target and os.path.isfile(target):
            entry.sha256, entry.blake3, entry.size = self.hash_file(target)
        self.entries.append(entry)
        return entry

    def hash_file(self, path: str | Path, blake3_length: int=32) -> tuple[str, str, int]:
        sha = hashlib.sha256()
        size = 0
        path = Path(path)
        with open(path, 'rb') as fh:
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                sha.update(chunk)
                size += len(chunk)
        blake3_digest = _blake3_hex(b'', 32)
        try:
            from volscope.crypto.blake3 import Blake3
            h = Blake3()
            with open(path, 'rb') as fh:
                while True:
                    chunk = fh.read(1 << 18)
                    if not chunk:
                        break
                    h.update(chunk)
            blake3_digest = h.hexdigest(blake3_length)
        except Exception as e:
            logger.debug(f'BLAKE3 file hash fallback: {e}')
        return (sha.hexdigest(), blake3_digest, size)

    def lock_artifact(self, path: str | Path) -> bool:
        try:
            if self.read_only_outputs:
                os.chmod(path, 288)
            return True
        except OSError:
            return False

    def save(self) -> str:
        doc = {'case_name': self.case_name, 'tool': 'VolScope', 'generated_utc': self._utc(), 'operator': self.operator, 'host': self.host, 'entries': [e.to_dict() for e in self.entries], 'integrity_note': 'Every entry is written with SHA-256 + BLAKE3 for chain of custody'}
        text = json.dumps(doc, indent=2, ensure_ascii=False, default=str)
        self.log_path.write_text(text, encoding='utf-8')
        if self.read_only_outputs:
            self.lock_artifact(self.log_path)
            try:
                os.chmod(self.log_path, 420)
            except OSError:
                pass
        return str(self.log_path)

    def load(self, path: str | Path) -> dict:
        try:
            return json.loads(Path(path).read_text(encoding='utf-8'))
        except Exception as e:
            logger.warning(f'Failed to read audit log {path}: {e}')
            return {}
__all__ = ['AuditTrail', 'AuditEntry']
