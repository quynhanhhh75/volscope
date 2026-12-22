from __future__ import annotations
import logging
import struct
from dataclasses import dataclass
from typing import Optional
from volscope.parser import MemoryParser
from volscope.windows.structures import PAGE_SIZE, PAGE_MASK, PTE_PRESENT, PTE_LARGE_PAGE
logger = logging.getLogger('volscope.vat')

@dataclass
class VAddrTranslation:
    virtual_address: int
    physical_address: int
    page_size: int
    valid: bool
    page_table_entries: list[int]
    is_large_page: bool = False
    error: str = ''

    def to_dict(self) -> dict:
        return {'virtual': hex(self.virtual_address), 'physical': hex(self.physical_address), 'page_size': self.page_size, 'valid': self.valid, 'entries': [hex(e) for e in self.page_table_entries], 'is_large_page': self.is_large_page, 'error': self.error}

class WindowsVirtualAddressTranslator:
    PML4_SHIFT = 39
    PDP_SHIFT = 30
    PD_SHIFT = 21
    PT_SHIFT = 12

    def __init__(self, parser: MemoryParser, dtb: int):
        self.parser = parser
        self.dtb = dtb & ~PAGE_MASK
        self._cache: dict[int, VAddrTranslation] = {}
        logger.debug(f'VAT init: DTB={self.dtb:#x}')

    def translate(self, virtual: int) -> VAddrTranslation:
        if virtual in self._cache:
            return self._cache[virtual]
        result = self._do_translate(virtual)
        self._cache[virtual] = result
        return result

    def _do_translate(self, va: int) -> VAddrTranslation:
        if not self._is_canonical(va):
            return VAddrTranslation(virtual_address=va, physical_address=0, page_size=0, valid=False, page_table_entries=[0, 0, 0, 0], error='non-canonical address')
        phys_mask = (1 << 52) - 1 & ~PAGE_MASK
        pml4_idx = va >> self.PML4_SHIFT & 511
        pdp_idx = va >> self.PDP_SHIFT & 511
        pd_idx = va >> self.PD_SHIFT & 511
        pt_idx = va >> self.PT_SHIFT & 511
        offset = va & PAGE_MASK
        pml4e_addr = self.dtb + pml4_idx * 8
        pml4e = self.parser.read_u64(pml4e_addr)
        entries: list[int] = [pml4e, 0, 0, 0]
        if not pml4e & PTE_PRESENT:
            return self._invalid(va, entries, 'PML4E not present')
        pdpte_base = pml4e & phys_mask
        pdpte_addr = pdpte_base + pdp_idx * 8
        pdpte = self.parser.read_u64(pdpte_addr)
        entries[1] = pdpte
        if not pdpte & PTE_PRESENT:
            return self._invalid(va, entries, 'PDPTE not present')
        if pdpte & PTE_LARGE_PAGE:
            phys_base = pdpte & (1 << 52) - 1 & ~((1 << 30) - 1)
            phys = phys_base + (va & (1 << 30) - 1)
            result = VAddrTranslation(virtual_address=va, physical_address=phys, page_size=1 << 30, valid=True, page_table_entries=entries, is_large_page=True)
            return result
        pde_base = pdpte & phys_mask
        pde_addr = pde_base + pd_idx * 8
        pde = self.parser.read_u64(pde_addr)
        entries[2] = pde
        if not pde & PTE_PRESENT:
            return self._invalid(va, entries, 'PDE not present')
        if pde & PTE_LARGE_PAGE:
            phys_base = pde & (1 << 52) - 1 & ~((1 << 21) - 1)
            phys = phys_base + (va & (1 << 21) - 1)
            result = VAddrTranslation(virtual_address=va, physical_address=phys, page_size=1 << 21, valid=True, page_table_entries=entries, is_large_page=True)
            return result
        pte_base = pde & phys_mask
        pte_addr = pte_base + pt_idx * 8
        pte = self.parser.read_u64(pte_addr)
        entries[3] = pte
        if not pte & PTE_PRESENT:
            return self._invalid(va, entries, 'PTE not present')
        phys = pte & phys_mask | offset
        return VAddrTranslation(virtual_address=va, physical_address=phys, page_size=PAGE_SIZE, valid=True, page_table_entries=entries)

    def _is_canonical(self, va: int) -> bool:
        if va < 1 << 47:
            return True
        top_bits = va >> 47 & 131071
        return top_bits == 0 or top_bits == 131071

    def _invalid(self, va: int, entries: list[int], error: str) -> VAddrTranslation:
        return VAddrTranslation(virtual_address=va, physical_address=0, page_size=0, valid=False, page_table_entries=entries, error=error)

    def read_virt(self, virtual: int, size: int) -> bytes:
        result = bytearray()
        pos = 0
        current_va = virtual
        while pos < size:
            page_end = (current_va & ~PAGE_MASK) + PAGE_SIZE
            read_size = min(size - pos, page_end - current_va)
            tr = self.translate(current_va)
            if not tr.valid:
                result.extend(b'\x00' * read_size)
            else:
                data = self.parser.read(tr.physical_address, read_size)
                result.extend(data)
            pos += read_size
            current_va += read_size
        return bytes(result)

    def read_ptr_virt(self, va: int) -> int:
        return struct.unpack('<Q', self.read_virt(va, 8))[0]

    def read_u64_virt(self, va: int) -> int:
        return struct.unpack('<Q', self.read_virt(va, 8))[0]

    def read_u32_virt(self, va: int) -> int:
        return struct.unpack('<I', self.read_virt(va, 4))[0]

    def read_u16_virt(self, va: int) -> int:
        return struct.unpack('<H', self.read_virt(va, 2))[0]

    def read_u8_virt(self, va: int) -> int:
        return struct.unpack('<B', self.read_virt(va, 1))[0]

    def read_wstring_virt(self, va: int, max_len: int=256) -> str:
        data = self.read_virt(va, max_len * 2)
        for i in range(0, len(data) - 1, 2):
            if data[i:i + 2] == b'\x00\x00':
                data = data[:i]
                break
        try:
            return data.decode('utf-16-le', errors='replace')
        except Exception:
            return data.hex()

    def read_cstring_virt(self, va: int, max_len: int=256) -> str:
        data = self.read_virt(va, max_len)
        nul = data.find(b'\x00')
        if nul >= 0:
            data = data[:nul]
        try:
            return data.decode('utf-8', errors='replace')
        except Exception:
            return data.hex()
__all__ = ['WindowsVirtualAddressTranslator', 'VAddrTranslation']
