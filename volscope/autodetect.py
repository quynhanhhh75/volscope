from __future__ import annotations
import logging
import re
from dataclasses import dataclass, field
from typing import Any
from volscope.parser import MemoryParser, open_parser
logger = logging.getLogger('volscope.autodetect')

@dataclass
class OSInfo:
    os: str = 'unknown'
    kernel_version: str = ''
    arch: str = ''
    build: str = ''
    detection_method: str = ''
    confidence: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {'os': self.os, 'kernel_version': self.kernel_version, 'arch': self.arch, 'build': self.build, 'detection_method': self.detection_method, 'confidence': self.confidence, 'details': self.details}

class OSDetector:
    LINUX_BANNER_MAGIC = b'Linux version '

    def detect(self, dump_path: str) -> dict:
        return self._detect(dump_path).to_dict()

    def _detect(self, dump_path: str) -> OSInfo:
        try:
            parser = open_parser(dump_path)
        except FileNotFoundError as e:
            return OSInfo(os='unknown', details={'error': str(e)})
        try:
            win_info = self._try_windows(parser)
            if win_info.os == 'windows':
                return win_info
            lin_info = self._try_linux(parser)
            if lin_info.os == 'linux':
                return lin_info
            return OSInfo(os='unknown', details={'windows_attempt': win_info.details, 'linux_attempt': lin_info.details})
        finally:
            parser.close()

    def _try_windows(self, parser: MemoryParser) -> OSInfo:
        try:
            with open(parser.path, 'rb') as f:
                sig = f.read(4)
            if sig == b'MDMP':
                return OSInfo(os='windows', kernel_version='minidump', arch='x64', detection_method='MiniDump signature', confidence=1.0, details={'format': 'minidump', 'user_mode': True, 'message': 'Windows user-mode MiniDump (.dmp)'})
        except Exception:
            pass
        from volscope.windows.runner import WindowsPluginRunner
        runner = WindowsPluginRunner(parser)
        kusd = runner.detect_kusd()
        if kusd:
            return OSInfo(os='windows', kernel_version=f'{kusd.nt_major}.{kusd.nt_minor}.{kusd.build_number}', arch='x64', build=str(kusd.build_number), detection_method='KUSER_SHARED_DATA', confidence=1.0, details={'windows_version': kusd.windows_version, 'system_root': kusd.system_root, 'product_type': kusd.product_type, 'nt_major': kusd.nt_major, 'nt_minor': kusd.nt_minor})
        procs = runner.find_eprocess_list()
        known_procs = sum((1 for p in procs if p.name in {'System', 'smss.exe', 'csrss.exe', 'svchost.exe'}))
        if known_procs >= 2:
            return OSInfo(os='windows', arch='x64', detection_method='EPROCESS_scan', confidence=0.7, details={'process_count': len(procs), 'known_processes_found': known_procs})
        return OSInfo(os='unknown', details={'windows_error': 'KUSD not found'})

    def _try_linux(self, parser: MemoryParser) -> OSInfo:
        for offset in parser.scan(self.LINUX_BANNER_MAGIC, step=1):
            data = parser.read(offset, 256)
            end = data.find(b'\n')
            if end < 0:
                end = data.find(b'\x00')
            if end < 0:
                end = 256
            banner = data[:end].decode('utf-8', errors='replace')
            m = re.search('Linux version (\\d+\\.\\d+\\.\\d+[^\\s]*)', banner)
            if m:
                version = m.group(1)
                return OSInfo(os='linux', kernel_version=version, arch='x86_64', detection_method='linux_banner', confidence=0.95, details={'banner': banner[:200]})
            return OSInfo(os='linux', arch='x86_64', detection_method='linux_banner_partial', confidence=0.5, details={'banner': banner[:200]})
        return OSInfo(os='unknown', details={'linux_error': 'banner not found'})
__all__ = ['OSDetector', 'OSInfo']
