from __future__ import annotations
import logging
import struct
from typing import Optional
from volscope.parser import MemoryParser
logger = logging.getLogger('volscope.windows.kdbg_decrypt')
KDBG_MAGIC = b'KDBG'
MASK64 = (1 << 64) - 1
BLOCK_LEN = 0x200
OFF_KI_WAIT_NEVER = 0x100
OFF_KI_WAIT_ALWAYS = 0x108
ENCODED_FIELD_OFFSETS = {'PsActiveProcessHead': 0x10, 'PsLoadedModuleList': 0x18, 'PsCpuTypeList': 0x58, 'KiProcessorBlock': 0x1d0}
PLAINTEXT_CANDIDATE_OFFSETS = (0x00, 0x08, 0x10, 0x18, 0x20, 0x48)

def ror64(value: int, count: int) -> int:
    count &= 63
    if count == 0:
        return value & MASK64
    return (value >> count | value << 64 - count) & MASK64

def rol64(value: int, count: int) -> int:
    return ror64(value, -count)

def decode_pointer(encoded: int, ki_wait_never: int, ki_wait_always: int) -> int:
    """Decode an obfuscated KDBG list pointer (Windows 8+ 64-bit).

    decode: ror64(encoded ^ KiWaitNever, KiWaitNever & 0xff) ^ KiWaitAlways
    """
    return (ror64(encoded ^ ki_wait_never, ki_wait_never & 255) ^ ki_wait_always) & MASK64

def encode_pointer(decoded: int, ki_wait_never: int, ki_wait_always: int) -> int:
    """Inverse of decode_pointer - used by the synthetic dump generator/tests."""
    return (rol64(decoded ^ ki_wait_always, ki_wait_never & 255) ^ ki_wait_never) & MASK64

def is_kernel_ptr64(va: int) -> bool:
    return 0xFFFF800000000000 <= va <= MASK64

class KdbgDecodeReport:
    def __init__(self):
        self.kdbg_phys: int = 0
        self.build: int = 0
        self.ki_wait_never: int = 0
        self.ki_wait_always: int = 0
        self.pointers: dict[str, int] = {}
        self.plaintext_candidates: list[int] = []
        self.source: str = 'none'

    def to_dict(self) -> dict:
        return {'kdbg_phys': hex(self.kdbg_phys), 'build': self.build, 'ki_wait_never': hex(self.ki_wait_never), 'ki_wait_always': hex(self.ki_wait_always), 'decoded_pointers': {k: hex(v) for k, v in self.pointers.items()}, 'plaintext_candidates': [hex(v) for v in self.plaintext_candidates], 'source': self.source}

class KdbgDecoder:
    """Decode KDDEBUGGER_DATA64 blocks for Windows 8/10/11 x64 dumps.

    Windows 8+ encodes the KDBG list pointers with KiWaitNever/KiWaitAlways
    (ROR + XOR). Both masks live inside the KDBG block itself (0x100/0x108),
    so we read them and decode every list pointer. Blocks with zero masks are
    plaintext (Win7-era or synthetic dumps): kernel-shaped qwords from the
    first 0x48 bytes are exposed as plaintext candidates for the caller to
    validate.
    """

    def __init__(self, parser: MemoryParser):
        self.parser = parser

    def find_kdbg_blocks(self, limit: int=4) -> list[int]:
        """Return physical addresses of KDBG blocks in the dump.

        Handles compressed/paged formats (RDMP, BMP) where the file layout
        differs from the physical address space: the parser's read() applies
        the page mapping, so we scan physical space in chunks and convert
        file hits back through the parser mapping when possible.
        """
        size = self.parser.info.size
        max_phys = getattr(self.parser.info, 'max_physical', 0) or size
        hits: list[int] = []
        chunk = 8 * 1024 * 1024
        overlap = len(KDBG_MAGIC) - 1
        pos = 0
        while pos < max_phys and len(hits) < limit:
            end = min(pos + chunk, max_phys)
            data = self.parser.read(pos, end - pos)
            search = 0
            while True:
                idx = data.find(KDBG_MAGIC, search)
                if idx < 0:
                    break
                hits.append(pos + idx)
                if len(hits) >= limit:
                    break
                search = idx + 1
            if end >= max_phys or len(hits) >= limit:
                break
            pos = end - overlap
        if hits:
            return [h for h in hits if h + BLOCK_LEN <= max_phys]
        mm = getattr(self.parser, '_mmap', None)
        if mm is None:
            return []
        pos = 0
        while len(hits) < limit:
            idx = mm.find(KDBG_MAGIC, pos)
            if idx < 0:
                break
            hits.append(idx)
            pos = idx + 1
        return [h for h in hits if h + BLOCK_LEN <= size]

    def decode(self, kdbg_phys: Optional[int]=None) -> Optional[KdbgDecodeReport]:
        if kdbg_phys is None:
            blocks = self.find_kdbg_blocks()
            if not blocks:
                return None
            kdbg_phys = blocks[0]
        max_phys = getattr(self.parser.info, 'max_physical', 0) or self.parser.info.size
        if kdbg_phys + BLOCK_LEN > max_phys:
            return None
        raw = self.parser.read(kdbg_phys, BLOCK_LEN)
        if raw[:4] != KDBG_MAGIC:
            return None
        report = KdbgDecodeReport()
        report.kdbg_phys = kdbg_phys
        ki_wait_never = struct.unpack_from('<Q', raw, OFF_KI_WAIT_NEVER)[0]
        ki_wait_always = struct.unpack_from('<Q', raw, OFF_KI_WAIT_ALWAYS)[0]
        report.ki_wait_never = ki_wait_never
        report.ki_wait_always = ki_wait_always
        if ki_wait_never == 0 and ki_wait_always == 0:
            report.source = 'plaintext'
            for off in PLAINTEXT_CANDIDATE_OFFSETS:
                val = struct.unpack_from('<Q', raw, off)[0]
                if is_kernel_ptr64(val) and val not in report.plaintext_candidates:
                    report.plaintext_candidates.append(val)
            return report
        report.source = 'encoded'
        for name, off in ENCODED_FIELD_OFFSETS.items():
            encoded = struct.unpack_from('<Q', raw, off)[0]
            decoded = decode_pointer(encoded, ki_wait_never, ki_wait_always)
            if decoded:
                report.pointers[name] = decoded
        logger.info(f'KDBG@{kdbg_phys:#x}: KiWaitNever={ki_wait_never:#x} KiWaitAlways={ki_wait_always:#x} decoded {len(report.pointers)} pointers')
        return report

    def decode_all_blocks(self) -> list[KdbgDecodeReport]:
        out = []
        for kdbg_phys in self.find_kdbg_blocks():
            rep = self.decode(kdbg_phys=kdbg_phys)
            if rep is not None:
                out.append(rep)
        return out
__all__ = ['KdbgDecoder', 'KdbgDecodeReport', 'decode_pointer', 'encode_pointer', 'ror64', 'rol64', 'is_kernel_ptr64']
