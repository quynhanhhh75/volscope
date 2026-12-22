from __future__ import annotations
import logging
import re
import struct
from dataclasses import dataclass, field
from volscope.parser import MemoryParser
from volscope.windows.kdbg import KdbgEngine, LayoutProfile
logger = logging.getLogger('volscope.windows.langdetect')
RUNTIME_HINTS = {'Go': (b'Go buildinf:', b'gopclntab', b'runtime.goexit', b'\xff Go buildinf:'), 'Rust': (b'rustc/', b'core::panicking', b'panicked at', b'.rust_begin_unwind'), 'DotNet': (b'clr.dll', b'coreclr.dll', b'mscoree.dll', b'BSJB'), 'Python': (b'python3', b'PyInstaller', b'MEI\x0c\x0b\n\x0b\x08', b'Py_Initialize'), 'Nim': (b'NimMain', b'nim_program_result', b'__nimrtl'), 'Zig': (b'zig compile', b'__zig_'), 'PowerShell': (b'System.Management.Automation', b'$ScriptBlock')}
LANG_CONFIDENCE_NAMES = {'Go', 'Rust', 'DotNet', 'Python', 'Nim', 'Zig', 'PowerShell'}
GO_MAGIC_LE = 4294967291
DOTNET_BSJB = b'BSJB'

@dataclass
class LangFingerprint:
    lang: str
    confidence: float
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {'lang': self.lang, 'confidence': round(self.confidence, 2), 'evidence': self.evidence[:8]}

class LangDetectEngine:

    def __init__(self, parser: MemoryParser, engine: KdbgEngine | None=None):
        self.parser = parser
        self.engine = engine or KdbgEngine(parser)

    def fingerprint_region(self, data: bytes) -> LangFingerprint | None:
        scores: dict[str, list[str]] = {}
        for lang, hints in RUNTIME_HINTS.items():
            for h in hints:
                if h in data:
                    scores.setdefault(lang, []).append(h.decode('latin-1', errors='replace'))
        if not scores:
            if data[:2] == b'MZ' and b'Rich' in data[:4096]:
                return LangFingerprint(lang='C/C++ (MSVC)', confidence=0.6, evidence=['Rich Header'])
            if data[:2] == b'MZ':
                return LangFingerprint(lang='Native PE', confidence=0.3, evidence=['MZ'])
            return None
        best = max(scores, key=lambda k: len(scores[k]))
        total_hints = sum((len(v) for v in scores.values()))
        conf = len(scores[best]) / total_hints
        if best == 'Go' and data[:2] != b'MZ' and (b'gopclntab' not in data):
            conf *= 0.8
        return LangFingerprint(lang=best, confidence=conf, evidence=scores[best])

    def scan_process_by_strings(self, proc_offset: int, layout: LayoutProfile, sample_pages: int=48) -> dict:
        window = min(sample_pages * 4096, 2 * 1024 * 1024)
        start = max(0, proc_offset - 1048576)
        data = self.parser.read(start, window)
        fp = self.fingerprint_region(data)
        return fp.to_dict() if fp else {}

    def run(self) -> dict:
        ctx = self.engine.locate()
        rows = []
        if ctx and ctx.arch == 'x86' and ctx.ps_active_process_head_va:
            layout = self.engine.derive_layout_x86()
            if layout:
                for proc in self.engine.walk_processes(layout):
                    if proc.pid in (0, 4) or not proc.name:
                        continue
                    fp = self.scan_process_by_strings(proc.offset, layout)
                    if fp:
                        rows.append({'pid': proc.pid, 'process': proc.name, 'lang': fp['lang'], 'confidence': fp['confidence'], 'evidence': ', '.join(fp['evidence'][:4])})
        return {'rows': rows}

    def scan_dump_go_implants(self) -> list[dict]:
        findings = []
        seen = set()
        for off in self.parser.scan(b'Go buildinf:'):
            page = off // 4096
            if page in seen:
                continue
            seen.add(page)
            window = self.parser.read(max(0, off - 4096), 16384)
            sliver_hits = [m for m in (b'sliver/implant', b'sliverpb', b'BeaconJitter', b'poseidon', b'mtls') if m in window]
            pkg_names = re.findall(b'(?:github\\.com|gitea\\.com)/[a-zA-Z0-9_./-]{3,80}', window)
            findings.append({'offset': hex(off), 'is_sliver': bool(sliver_hits), 'sliver_evidence': [h.decode() for h in sliver_hits], 'packages': [p.decode('latin-1', errors='replace') for p in pkg_names[:6]]})
            if len(findings) >= 20:
                break
        return findings

class C2ScanEngine:

    def __init__(self, parser: MemoryParser):
        self.parser = parser

    @staticmethod
    def xor_bytes(data: bytes, key: bytes) -> bytes:
        return bytes((b ^ key[i % len(key)] for i, b in enumerate(data)))

    def try_cs_config(self, blob: bytes) -> dict | None:
        for key in (b'.', b'i', b'\x00'):
            dec = self.xor_bytes(blob, key)
            if dec[:4] not in (b'\x00\x01\x00\x01', b'\x00\x02\x00\x01'):
                continue
            cfg = {'framework': 'Cobalt Strike', 'xor_key': key.hex()}
            pos = 4
            while pos + 4 <= min(len(dec), 4096):
                t, ln = struct.unpack_from('<HH', dec, pos)
                pos += 4
                if ln > 1024 or pos + ln > len(dec):
                    break
                val = dec[pos:pos + ln]
                pos += ln
                if t == 1:
                    cfg['beacon_type'] = val.decode('utf-16-le', errors='replace') if b'\x00' in val else val.decode('latin-1', errors='replace')
                elif t == 2:
                    cfg['port'] = struct.unpack('<H', val[:2])[0] if ln >= 2 else None
                elif t == 3:
                    cfg['sleep_ms'] = struct.unpack('<I', val[:4])[0] if ln >= 4 else None
                elif t == 4:
                    cfg['jitter'] = struct.unpack('<I', val[:4])[0] if ln >= 4 else None
                elif t == 16:
                    cfg['c2_urls'] = val.decode('utf-16-le', errors='replace') if b'\x00' in val else val.decode('latin-1', errors='replace')
                elif t == 19:
                    cfg['user_agent'] = val.decode('latin-1', errors='replace')
                elif t == 23:
                    cfg['watermark'] = struct.unpack('<I', val[:4])[0] if ln >= 4 else None
            if 'c2_urls' in cfg or 'beacon_type' in cfg:
                cfg['mitre'] = ['T1071.001']
                return cfg
        return None

    def hunt(self, max_blobs: int=4000) -> list[dict]:
        findings = []
        for off in self.parser.scan(b'\x00\x01\x00\x01\x00\x02', start=0):
            blob = self.parser.read(off - 4, 4096)
            cfg = self.try_cs_config(blob)
            if cfg:
                cfg['offset'] = hex(off - 4)
                findings.append(cfg)
                if len(findings) >= 20:
                    break
        go_implants = LangDetectEngine(self.parser).scan_dump_go_implants()
        for g in go_implants:
            if g['is_sliver']:
                findings.append({'framework': 'Sliver (Go implant)', 'offset': g['offset'], 'evidence': g['sliver_evidence'], 'packages': g['packages'], 'mitre': ['T1071.001', 'T1027']})
        for off in self.parser.scan(struct.pack('<I', 3735928559)):
            hdr = self.parser.read(off, 16)
            magic, size, cmd, agent = struct.unpack_from('<IIII', hdr)
            if size < 16 or size > 1 << 20:
                continue
            body = self.parser.read(off + 16, min(size, 64))
            if not body:
                continue
            ascii_ratio = sum(1 for b in body if 32 <= b < 127) / len(body)
            utf16_ratio = sum(1 for b in body[::2] if 32 <= b < 127) / max(1, len(body) // 2)
            if max(ascii_ratio, utf16_ratio) < 0.5:
                continue
            if ascii_ratio < 0.9 and utf16_ratio > 0.9:
                continue
            if not agent:
                continue
            if body.count(b'\x00') / len(body) > 0.4:
                continue
            findings.append({'framework': 'Havoc Demon (magic 0xDEADBEEF)', 'offset': hex(off), 'size': size, 'command_id': cmd, 'agent_id': hex(agent), 'mitre': ['T1071.001']})
            if len(findings) >= 30:
                break
        for pat, label in ((b'System.Management.Automation', 'Empire / Unmanaged PowerShell'), (b'Invoke-Empire', 'Empire cmdlet'), (b'/admin/get.php', 'Empire default URI'), (b'callback_jitter', 'Mythic callback config'), (b'BEGIN PUBLIC KEY', 'Sliver mTLS/WG pubkey'), (b'Mozilla/4.0 (compatible; MSIE 8.0', 'BRc4/Cobalt Strike default UA')):
            for off in self.parser.scan(pat):
                findings.append({'framework': label, 'offset': hex(off), 'matched': pat.decode('latin-1', errors='replace')[:48], 'mitre': ['T1071.001']})
                if len(findings) >= 40:
                    break
        return findings
__all__ = ['LangDetectEngine', 'LangFingerprint', 'C2ScanEngine', 'calc_entropy']
