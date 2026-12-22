from __future__ import annotations
import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterator
from volscope.parser import MemoryParser, open_parser
PAGE = 4096

@dataclass
class FoundString:
    offset: int
    encoding: str
    text: str
_ASCII_RUN = re.compile(b'[\\x20-\\x7e]{6,}')

def _iter_chunks(parser: MemoryParser, start: int, end: int, chunk: int=1 << 20):
    pos = start
    while pos < end:
        size = min(chunk, end - pos)
        yield (pos, parser.read(pos, size))
        pos += size

def extract_strings(parser: MemoryParser, min_len: int=6, encoding: str='both', start: int=0, end: int | None=None, limit: int=200000) -> list[FoundString]:
    end = end if end is not None else parser.info.size
    out: list[FoundString] = []
    carry = b''
    for pos, data in _iter_chunks(parser, start, end):
        data = carry + data
        data_base = pos - len(carry)
        if encoding in ('ascii', 'both'):
            for m in _ASCII_RUN.finditer(data):
                if m.start() < len(carry):
                    continue
                out.append(FoundString(data_base + m.start(), 'ascii', m.group().decode('latin-1')))
                if len(out) >= limit:
                    return out
        if encoding in ('utf16', 'both'):
            for m in re.finditer(b'(?:[\\x20-\\x7e]\\x00){%d,}' % min_len, data):
                if m.start() < len(carry):
                    continue
                raw = m.group()
                out.append(FoundString(data_base + m.start(), 'utf16', raw.decode('utf-16-le')))
                if len(out) >= limit:
                    return out
        carry = data[-(2 * PAGE):]
    return out

def carve_files(parser: MemoryParser, max_files: int=500) -> list[dict[str, Any]]:
    signatures = [(b'MZ', 'pe', 4096), (b'\x89PNG\r\n\x1a\n', 'png', 4096), (b'\xff\xd8\xff', 'jpg', 8192), (b'PK\x03\x04', 'zip', 1024), (b'%PDF-', 'pdf', 2048), (b"7z\xbc\xaf'\x1c", '7z', 1024), (b'Rar!\x1a\x07', 'rar', 1024), (b'1F\x8b', 'gzip', 512)]
    found: list[dict[str, Any]] = []
    seen: set[int] = set()
    for pos, data in _iter_chunks(parser, 0, parser.info.size):
        for sig, ftype, min_size in signatures:
            off = 0
            while len(found) < max_files:
                idx = data.find(sig, off)
                if idx == -1:
                    break
                addr = pos + idx
                off = idx + 1
                if addr in seen:
                    continue
                seen.add(addr)
                size = _estimate_size(parser, addr, ftype) or min_size
                found.append({'type': ftype, 'offset': addr, 'size': size, 'magic': sig.hex()})
        if len(found) >= max_files:
            break
    return found

def _estimate_size(parser: MemoryParser, addr: int, ftype: str) -> int:
    if ftype == 'pe':
        try:
            head = parser.read(addr, 512)
            if head[:2] != b'MZ':
                return 4096
            e_lfanew = int.from_bytes(head[60:64], 'little')
            if e_lfanew <= 0 or e_lfanew > 1024:
                return 4096
            size_image = int.from_bytes(parser.read(addr + e_lfanew + 80, 4), 'little')
            return size_image if 512 <= size_image <= 1073741824 else 4096
        except Exception:
            return 4096
    return 0

def file_hashes(path: str, algorithms: tuple[str, ...]=('md5', 'sha1', 'sha256')) -> dict[str, str]:
    h = {a: hashlib.new(a) for a in algorithms}
    with open(path, 'rb') as f:
        while True:
            block = f.read(1 << 20)
            if not block:
                break
            for hh in h.values():
                hh.update(block)
    return {a: hh.hexdigest() for a, hh in h.items()}

def region_hashes(parser: MemoryParser, offset: int, size: int, algorithms: tuple[str, ...]=('md5', 'sha256')) -> dict[str, str]:
    data = parser.read(offset, size)
    out = {}
    for a in algorithms:
        hh = hashlib.new(a)
        hh.update(data)
        out[a] = hh.hexdigest()
    return out

def shannon_entropy(parser: MemoryParser, window: int=PAGE) -> Iterator[dict[str, Any]]:
    for pos, data in _iter_chunks(parser, 0, parser.info.size):
        for off in range(0, len(data), window):
            chunk = data[off:off + window]
            if not chunk:
                continue
            counts = Counter(chunk)
            total = len(chunk)
            ent = -sum((c / total * math.log2(c / total) for c in counts.values()))
            if ent >= 7.0:
                yield {'offset': pos + off, 'size': len(chunk), 'entropy': round(ent, 3)}

def search_pattern(parser: MemoryParser, pattern: str, start: int=0, end: int | None=None, max_hits: int=10000) -> list[dict[str, Any]]:
    end = end if end is not None else parser.info.size
    try:
        raw = bytes.fromhex(pattern.replace(' ', ''))
        variants = [raw] if raw else []
    except ValueError:
        variants = []
    if not variants:
        b = pattern.encode('latin-1', errors='replace')
        variants = [b, b.decode('latin-1').encode('utf-16-le')]
    hits = []
    for variant in variants:
        for offset in parser.scan(variant, start=start, end=end):
            hits.append({'offset': offset, 'variant': variant.hex()})
            if len(hits) >= max_hits:
                return hits
    return hits

def read_virtual(dump_path: str, virtual: int, size: int, dtb: int | None=None) -> bytes:
    parser = open_parser(dump_path)
    try:
        from volscope.windows import WindowsPluginRunner
        from volscope.windows.vat import WindowsVirtualAddressTranslator
        runner = WindowsPluginRunner(parser)
        if dtb is None:
            kusd = runner.detect_kusd()
            dtb = runner.find_dtb()
            if not dtb:
                raise ValueError('DTB not found in dump; pass --dtb explicitly')
        vat = WindowsVirtualAddressTranslator(parser, dtb)
        return vat.read_virt(virtual, size)
    finally:
        parser.close()
__all__ = ['FoundString', 'extract_strings', 'carve_files', 'file_hashes', 'region_hashes', 'shannon_entropy', 'search_pattern', 'read_virtual']
