from __future__ import annotations
import struct
from dataclasses import dataclass
from volscope.parser import MemoryParser
from volscope.windows.structures import PAGE_MASK
PDE_PRESENT = 1 << 0
PDE_PAE_LARGE = 1 << 7
PDE_LARGE = 1 << 4
PHYS_MASK_32 = 4294963200
PHYS_MASK_2MB = 4292870144

@dataclass
class X86Translation:
    virtual_address: int
    physical_address: int
    valid: bool
    page_size: int
    error: str = ''

class X86Translator:

    def __init__(self, parser: MemoryParser, dtb: int, pae: bool):
        self.parser = parser
        self.dtb = dtb & ~PAGE_MASK
        self.pae = pae
        self._cache: dict[int, X86Translation] = {}

    def translate(self, va: int) -> X86Translation:
        va &= 4294967295
        cached = self._cache.get(va)
        if cached is not None:
            return cached
        result = self._translate_pae(va) if self.pae else self._translate_flat(va)
        if len(self._cache) > 65536:
            self._cache.clear()
        self._cache[va] = result
        return result

    def _translate_flat(self, va: int) -> X86Translation:
        pd_index = va >> 22 & 1023
        pt_index = va >> 12 & 1023
        offset = va & PAGE_MASK
        pde_addr = self.dtb + pd_index * 4
        pde = self.parser.read_u32(pde_addr)
        if not pde & PDE_PRESENT:
            return X86Translation(va, 0, False, 0, 'PDE not present')
        if pde & PDE_LARGE:
            phys = pde & PHYS_MASK_2MB | va & (1 << 22) - 1
            return X86Translation(va, phys, True, 1 << 22)
        pt_base = pde & PHYS_MASK_32
        pte = self.parser.read_u32(pt_base + pt_index * 4)
        if not pte & PDE_PRESENT:
            return X86Translation(va, 0, False, 0, 'PTE not present')
        return X86Translation(va, pte & PHYS_MASK_32 | offset, True, 4096)

    def _translate_pae(self, va: int) -> X86Translation:
        pdpt_index = va >> 30 & 3
        pd_index = va >> 21 & 511
        pt_index = va >> 12 & 511
        offset = va & PAGE_MASK
        pdpte = self.parser.read_u64(self.dtb + pdpt_index * 8)
        if not pdpte & PDE_PRESENT:
            return X86Translation(va, 0, False, 0, 'PDPTE not present')
        pd_base = pdpte & PHYS_MASK_32
        pde = self.parser.read_u64(pd_base + pd_index * 8)
        if not pde & PDE_PRESENT:
            return X86Translation(va, 0, False, 0, 'PDE not present')
        if pde & PDE_PAE_LARGE:
            phys = pde & PHYS_MASK_2MB | va & (1 << 21) - 1
            return X86Translation(va, phys, True, 1 << 21)
        pt_base = pde & PHYS_MASK_32
        pte = self.parser.read_u64(pt_base + pt_index * 8)
        if not pte & PDE_PRESENT:
            return X86Translation(va, 0, False, 0, 'PTE not present')
        return X86Translation(va, pte & PHYS_MASK_32 | offset, True, 4096)

    def read_virt(self, va: int, size: int) -> bytes:
        out = bytearray()
        pos = 0
        while pos < size:
            cur = va + pos & 4294967295
            tr = self.translate(cur)
            if tr.valid:
                chunk = min(size - pos, tr.page_size - (cur & tr.page_size - 1))
                out.extend(self.parser.read(tr.physical_address, chunk))
            else:
                chunk = min(size - pos, 4096 - (cur & PAGE_MASK))
                out.extend(b'\x00' * chunk)
            pos += chunk
        return bytes(out)

    def read_u8(self, va: int) -> int:
        return self.read_virt(va, 1)[0]

    def read_u16(self, va: int) -> int:
        return struct.unpack('<H', self.read_virt(va, 2))[0]

    def read_u32(self, va: int) -> int:
        return struct.unpack('<I', self.read_virt(va, 4))[0]

    def read_u64(self, va: int) -> int:
        return struct.unpack('<Q', self.read_virt(va, 8))[0]

    def read_cstring(self, va: int, max_len: int=256) -> str:
        data = self.read_virt(va, max_len)
        nul = data.find(b'\x00')
        if nul >= 0:
            data = data[:nul]
        try:
            return data.decode('utf-8', errors='replace')
        except Exception:
            return data.hex()

    def read_wstring(self, va: int, max_len: int=256) -> str:
        data = self.read_virt(va, max_len * 2)
        for i in range(0, len(data) - 1, 2):
            if data[i:i + 2] == b'\x00\x00':
                data = data[:i]
                break
        try:
            return data.decode('utf-16-le', errors='replace')
        except Exception:
            return data.hex()

def detect_pae_mode(parser: MemoryParser, dtb: int) -> bool:
    for pae in (False, True):
        tr = X86Translator(parser, dtb, pae)
        t = tr.translate(4292804608)
        if not t.valid:
            continue
        root = tr.read_wstring(4292804608 + 48, 40)
        if root.startswith('C:\\'):
            return pae
    return False

def validate_x86_dtb(parser: MemoryParser, dtb: int) -> bool:
    if not dtb or dtb & PAGE_MASK or dtb >= parser.info.max_physical:
        return False
    return detect_pae_mode(parser, dtb)
__all__ = ['X86Translator', 'X86Translation', 'detect_pae_mode', 'validate_x86_dtb']
