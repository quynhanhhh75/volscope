from __future__ import annotations
import logging
import math
import struct
from dataclasses import dataclass
from typing import Iterator, Optional
from volscope.parser import MemoryParser
from volscope.windows.kdbg import KdbgEngine, LayoutProfile, KERNEL_MIN_X86, _is_kernel_ptr_x86
logger = logging.getLogger('volscope.windows.vad')
PAGE_SIZE = 4096
PROTECTION_MAP = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 3: 'PAGE_EXECUTE', 4: 'PAGE_EXECUTE', 6: 'PAGE_EXECUTE_READ', 7: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE_READ', 17: 'PAGE_EXECUTE_READWRITE', 25: 'PAGE_EXECUTE_READ', 26: 'PAGE_EXECUTE_READWRITE'}
PROTECTION_MAP_WIN10 = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 3: 'PAGE_READWRITE', 4: 'PAGE_WRITECOPY', 5: 'PAGE_EXECUTE', 6: 'PAGE_EXECUTE_READ', 7: 'PAGE_EXECUTE_READWRITE', 8: 'PAGE_EXECUTE_WRITECOPY', 9: 'PAGE_NOACCESS|GUARD', 10: 'PAGE_READONLY|GUARD', 18: 'PAGE_READONLY|NO_CACHE', 25: 'PAGE_READONLY|WRITECOMBINE'}
SHELLCODE_SIGS = (b'eH\x8b\x04%`\x00\x00\x00', b'\x0f\x05\xc3', b'VW\x89\xe1\xfcf\x81\xc1', b'\xfc\xe8\x82\x00\x00\x00', b'MZ\xe8')

@dataclass
class VadRegion:
    start_va: int
    end_va: int
    protection: str
    flags_private: bool
    file_backed: bool
    node_offset: int
    size: int

    @property
    def is_unbacked_exec(self) -> bool:
        return not self.file_backed and ('EXEC' in self.protection or self.protection == 'UNKNOWN_RX')

    @property
    def is_rwx(self) -> bool:
        return self.protection in ('PAGE_EXECUTE_READWRITE', 'PAGE_EXECUTE_WRITECOPY')

    def to_dict(self) -> dict:
        return {'start': hex(self.start_va), 'end': hex(self.end_va), 'protection': self.protection, 'private': self.flags_private, 'file_backed': self.file_backed, 'size': hex(self.size)}

class VadWalker:

    def __init__(self, parser: MemoryParser, layout: LayoutProfile | None=None):
        self.parser = parser
        self.layout = layout
        self._detected_layout: tuple[int, int, int, int] | None = None

    def walk_x64(self, vad_root_va: int) -> list[VadRegion]:
        regions = []
        stack = [vad_root_va]
        seen = set()
        phys_mask = (1 << 52) - 1 & ~4095
        while stack and len(regions) < 4096:
            node = stack.pop()
            if node in seen or node == 0:
                continue
            seen.add(node)
            pa = node & phys_mask
            if pa <= 0 or pa + 96 > self.parser.info.size:
                continue
            try:
                left = self.parser.read_u64(pa)
                right = self.parser.read_u64(pa + 8)
                mmvad_va = self.parser.read_u64(pa + 16) & phys_mask
                if mmvad_va == 0 or mmvad_va + 80 > self.parser.info.size:
                    continue
                start = self.parser.read_u64(mmvad_va + 24) << 12
                end = self.parser.read_u64(mmvad_va + 32) + 1 << 12
                prot_flags = self.parser.read_u32(mmvad_va + 52)
                protection = PROTECTION_MAP_WIN10.get(prot_flags & 31, f'UNKNOWN_{prot_flags & 31}')
                private = bool(self.parser.read_u32(mmvad_va + 60) & 1)
                commit_type = self.parser.read_u32(mmvad_va + 56)
                file_backed = commit_type not in (3, 1) and (not private)
                if end > start and end - start < 1 << 44:
                    regions.append(VadRegion(start_va=start, end_va=end, protection=protection, flags_private=private, file_backed=file_backed, node_offset=node, size=end - start))
                stack.append(left)
                stack.append(right)
            except Exception:
                continue
        return regions

    def walk_x86(self, vad_root_va: int, proc_pa: int=0) -> list[VadRegion]:
        layout = self._detect_x86_layout(vad_root_va)
        if layout is None:
            return []
        lo, ro, so, eo = layout
        regions = []
        stack = [vad_root_va]
        seen = set()
        while stack and len(regions) < 4096:
            node = stack.pop()
            if node in seen or not _is_kernel_ptr_x86(node):
                continue
            seen.add(node)
            pa = node - KERNEL_MIN_X86
            if pa < 4096 or pa + 64 > self.parser.info.size:
                continue
            start = self.parser.read_u32(pa + so) << 12
            end = self.parser.read_u32(pa + eo) + 1 << 12
            flags = self.parser.read_u32(pa + 16)
            protection = PROTECTION_MAP.get(flags >> 24 & 31, 'UNKNOWN_RX')
            private = bool(flags >> 19 & 1) or bool(flags >> 16 & 1)
            file_backed = not private
            if end > start and end - start < 1 << 40:
                regions.append(VadRegion(start_va=start, end_va=end, protection=protection, flags_private=private, file_backed=file_backed, node_offset=node, size=end - start))
            stack.append(self.parser.read_u32(pa + lo))
            stack.append(self.parser.read_u32(pa + ro))
        return regions

    def _detect_x86_layout(self, vad_root_va: int) -> Optional[tuple[int, int, int, int]]:
        if self._detected_layout is not None:
            return self._detected_layout
        variants = ((0, 4, 8, 12), (0, 4, 12, 16), (4, 0, 8, 12))
        best = None
        best_count = 0
        stack = [vad_root_va]
        checked = 0
        while stack and checked < 40:
            node = stack.pop()
            if not _is_kernel_ptr_x86(node):
                continue
            pa = node - KERNEL_MIN_X86
            if pa < 4096 or pa + 64 > self.parser.info.size:
                continue
            checked += 1
            for lo, ro, so, eo in variants:
                count = self._count_valid(self.parser.read_u32(pa + lo), lo, ro, so, eo) + self._count_valid(self.parser.read_u32(pa + ro), lo, ro, so, eo)
                if count > best_count:
                    best_count = count
                    best = (lo, ro, so, eo)
        if best and best_count >= 3:
            self._detected_layout = best
            logger.debug(f'VAD x86 layout detected: node={best} (score {best_count})')
            return best
        return None

    def _count_valid(self, root: int, lo: int, ro: int, so: int, eo: int) -> int:
        stack = [root]
        seen = set()
        count = 0
        while stack and count < 300:
            node = stack.pop()
            if node in seen or not _is_kernel_ptr_x86(node):
                continue
            seen.add(node)
            pa = node - KERNEL_MIN_X86
            if pa < 4096 or pa + 64 > self.parser.info.size:
                continue
            s = self.parser.read_u32(pa + so)
            e = self.parser.read_u32(pa + eo)
            if s == 0 or e < s or e > 524288:
                continue
            count += 1
            stack.append(self.parser.read_u32(pa + lo))
            stack.append(self.parser.read_u32(pa + ro))
        return count

def calc_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    ent = 0.0
    n = len(data)
    for c in freq:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent

class MalfindEngine:

    def __init__(self, parser: MemoryParser, engine: KdbgEngine | None=None):
        self.parser = parser
        self.engine = engine or KdbgEngine(parser)

    def run(self) -> dict:
        ctx = self.engine.locate()
        findings = []
        scanned_procs = 0
        if ctx and ctx.arch == 'x86' and ctx.ps_active_process_head_va:
            layout = self.engine.derive_layout_x86()
            if layout:
                walker = VadWalker(self.parser, layout)
                for proc in self.engine.walk_processes(layout):
                    if proc.pid in (0, 4) or not proc.name:
                        continue
                    if proc.directory_table_base == 0 or proc.directory_table_base >= self.parser.info.max_physical:
                        continue
                    scanned_procs += 1
                    vads = walker.walk_x86(self.parser.read_u32(proc.offset + layout.vad_root) if layout.vad_root else 0, proc.offset)
                    for vad in vads:
                        if not vad.is_rwx and (not vad.is_unbacked_exec):
                            continue
                        if vad.size > 32 * 1024 * 1024:
                            continue
                        finding = self._inspect_region(proc, vad)
                        if finding:
                            findings.append(finding)
        result = {'scanned_processes': scanned_procs, 'findings': findings}
        if not scanned_procs:
            result['note'] = 'Could not walk the VAD tree - falling back to a full-dump signature scan'
            result['findings'] = self._signature_fallback()
        return result

    def _inspect_region(self, proc, vad: VadRegion) -> dict | None:
        pa = self._va_to_pa_x86(vad.start_va, proc.directory_table_base)
        if pa < 0:
            return None
        head = self.parser.read(pa, 64)
        sig = 'none'
        for s in SHELLCODE_SIGS:
            if s in head:
                sig = s.hex()
                break
        mz = head[:2] == b'MZ'
        ent = round(calc_entropy(head), 2)
        suspicious = sig != 'none' or mz
        if not suspicious:
            return None
        return {'pid': proc.pid, 'process': proc.name, 'vad_start': hex(vad.start_va), 'vad_end': hex(vad.end_va), 'protection': vad.protection, 'entropy': ent, 'signature': sig, 'mz_header': mz, 'reason': 'Unbacked RWX/RX region with shellcode/PE signature', 'mitre': ['T1055.012']}

    def _va_to_pa_x86(self, va: int, dtb: int) -> int:
        from volscope.windows.paging86 import X86Translator, detect_pae_mode
        if not dtb:
            return -1
        try:
            tr = X86Translator(self.parser, dtb, detect_pae_mode(self.parser, dtb))
            t = tr.translate(va)
            return t.physical_address if t.valid else -1
        except Exception:
            return -1

    def _signature_fallback(self) -> list[dict]:
        findings = []
        seen = set()
        for sig in (b'eH\x8b\x04%`\x00\x00\x00', b'VW\x89\xe1\xfcf\x81\xc1', b'\xfc\xe8\x82\x00\x00\x00', b'MZ\xe8'):
            for off in self.parser.scan(sig):
                key = off // PAGE_SIZE
                if key in seen:
                    continue
                follow = self.parser.read(off + len(sig), 8)
                if not follow:
                    continue
                if sig == b'\xfc\xe8\x82\x00\x00\x00':
                    if follow[:2] not in (b'\x48\x31', b'\x55\x48', b'\x31\xdb', b'\x56\x54'):
                        continue
                if sig == b'MZ\xe8':
                    if follow[:2] not in (b'\x40\x00', b'\x50\x45', b'\x90\x00'):
                        continue
                seen.add(key)
                findings.append({'pid': 0, 'process': 'full dump', 'physical_offset': hex(off), 'signature': sig.hex(), 'reason': 'Shellcode signature found during physical scan', 'mitre': ['T1055.012']})
                if len(findings) >= 10:
                    break
        return findings

class VadWalkEngine:

    def __init__(self, parser: MemoryParser, engine: KdbgEngine | None=None):
        self.parser = parser
        self.engine = engine or KdbgEngine(parser)

    def run(self) -> dict:
        findings = []
        ctx = self.engine.locate()
        if ctx and ctx.arch == 'x86' and ctx.ps_active_process_head_va:
            layout = self.engine.derive_layout_x86()
            if layout and layout.vad_root:
                walker = VadWalker(self.parser, layout)
                for proc in self.engine.walk_processes(layout):
                    if proc.pid in (0, 4) or not proc.name or (not proc.directory_table_base):
                        continue
                    vads = walker.walk_x86(self.parser.read_u32(proc.offset + layout.vad_root), proc.offset)
                    image_vads = [v for v in vads if v.file_backed and v.flags_private is False]
                    if image_vads:
                        continue
                    vexec = [v for v in vads if 'EXEC' in v.protection and (not v.file_backed)]
                    if len(vexec) >= 1 and len(image_vads) == 0:
                        findings.append({'pid': proc.pid, 'process': proc.name, 'note': 'Executable regions present but the main image lacks a file-backed VAD - possible hollowing/stomping', 'vexec': [v.to_dict() for v in vexec[:3]], 'mitre': ['T1055.012', 'T1036.005']})
        return {'findings': findings}
__all__ = ['VadWalker', 'VadRegion', 'MalfindEngine', 'VadWalkEngine', 'calc_entropy']
