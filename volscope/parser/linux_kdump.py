from __future__ import annotations
import struct
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional
logger = logging.getLogger('volscope.parser.linux_kdump')
KDUMP_MAGIC = b'KDUMP'
KDUMP_MAGIC_OLD = b'KDUMP '
VMCOREINFO_MAGIC = b'VMCOREINFO'
ELF_MAGIC = b'\x7fELF'
PAGE_SIZE_DEFAULT = 4096

@dataclass
class VmcoreInfo:
    os_release: str = ''
    page_size: int = 4096
    kernel_version: str = ''
    raw_lines: list[str] = field(default_factory=list)
    symbols: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {'os_release': self.os_release, 'page_size': self.page_size, 'kernel_version': self.kernel_version, 'symbol_count': len(self.symbols), 'symbols_sample': dict(list(self.symbols.items())[:5])}

@dataclass
class KdumpSegment:
    phys_start: int
    phys_end: int
    file_offset: int

    @property
    def size(self) -> int:
        return self.phys_end - self.phys_start

    def to_dict(self) -> dict:
        return {'phys_start': hex(self.phys_start), 'phys_end': hex(self.phys_end), 'size': self.size, 'file_offset': hex(self.file_offset)}

class LinuxKdumpParser:

    def __init__(self, path: str):
        self.path = Path(path)
        if not self.path.exists():
            raise FileNotFoundError(f'Dump file not found: {self.path}')
        self.size = self.path.stat().st_size
        import mmap
        self._f = open(self.path, 'rb')
        try:
            self._mmap = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)
        except (mmap.error, ValueError):
            self._mmap = None
        self.format: str = 'unknown'
        self.segments: list[KdumpSegment] = []
        self.vmcoreinfo: Optional[VmcoreInfo] = None
        self.max_physical: int = 0
        self._parse()

    def _read(self, offset: int, size: int) -> bytes:
        if offset + size > self.size:
            return b'\x00' * size
        if self._mmap is not None:
            return bytes(self._mmap[offset:offset + size])
        self._f.seek(offset)
        return self._f.read(size)

    def _u16(self, off):
        return struct.unpack('<H', self._read(off, 2))[0]

    def _u32(self, off):
        return struct.unpack('<I', self._read(off, 4))[0]

    def _u64(self, off):
        return struct.unpack('<Q', self._read(off, 8))[0]

    def _parse(self) -> None:
        magic = self._read(0, 6)
        if magic.startswith(KDUMP_MAGIC):
            self.format = 'kdump_legacy'
            self._parse_kdump_header()
        elif magic.startswith(ELF_MAGIC):
            self.format = 'kdump_elf'
            self._parse_elf()
        else:
            logger.warning(f'Unknown kdump format (magic={magic[:8]!r})')
            self._parse_elf()

    def _parse_kdump_header(self) -> None:
        logger.info('Legacy KDUMP format detected, treating as ELF')
        self._parse_elf()

    def _parse_elf(self) -> None:
        ei_class = self._u8(4)
        if ei_class == 2:
            self._parse_elf64()
        elif ei_class == 1:
            self._parse_elf32()
        else:
            logger.warning(f'Unknown ELF class: {ei_class}')

    def _u8(self, off):
        return self._read(off, 1)[0]

    def _parse_elf64(self) -> None:
        if self.size < 64:
            return
        e_phoff = self._u64(32)
        e_phentsize = self._u16(54)
        e_phnum = self._u16(56)
        PT_LOAD = 1
        PT_NOTE = 4
        self.segments = []
        for i in range(e_phnum):
            ph_off = e_phoff + i * e_phentsize
            if ph_off + 56 > self.size:
                break
            p_type = self._u32(ph_off)
            p_offset = self._u64(ph_off + 8)
            p_paddr = self._u64(ph_off + 24)
            p_filesz = self._u64(ph_off + 32)
            p_memsz = self._u64(ph_off + 40)
            if p_type == PT_LOAD:
                seg = KdumpSegment(phys_start=p_paddr, phys_end=p_paddr + p_filesz, file_offset=p_offset)
                self.segments.append(seg)
                if seg.phys_end > self.max_physical:
                    self.max_physical = seg.phys_end
            elif p_type == PT_NOTE:
                self._parse_notes_elf64(p_offset, p_filesz)
        logger.info(f'ELF64 kdump: {len(self.segments)} LOAD segments, max_phys={self.max_physical:#x}')

    def _parse_elf32(self) -> None:
        if self.size < 52:
            return
        e_phoff = self._u32(28)
        e_phentsize = self._u16(42)
        e_phnum = self._u16(44)
        for i in range(e_phnum):
            ph_off = e_phoff + i * e_phentsize
            if ph_off + 32 > self.size:
                break
            p_type = self._u32(ph_off)
            p_offset = self._u32(ph_off + 4)
            p_paddr = self._u32(ph_off + 12)
            p_filesz = self._u32(ph_off + 16)
            if p_type == 1:
                self.segments.append(KdumpSegment(phys_start=p_paddr, phys_end=p_paddr + p_filesz, file_offset=p_offset))
                if p_paddr + p_filesz > self.max_physical:
                    self.max_physical = p_paddr + p_filesz

    def _parse_notes_elf64(self, offset: int, size: int) -> None:
        if offset + size > self.size:
            return
        pos = offset
        end = offset + size
        while pos + 12 < end:
            n_namesz = self._u32(pos)
            n_descsz = self._u32(pos + 4)
            n_type = self._u32(pos + 8)
            namesz_padded = n_namesz + 3 & ~3
            descsz_padded = n_descsz + 3 & ~3
            name = self._read(pos + 12, n_namesz).rstrip(b'\x00').decode('ascii', errors='replace')
            desc = self._read(pos + 12 + namesz_padded, n_descsz)
            if name == 'VMCOREINFO' or n_type == 16777218:
                self.vmcoreinfo = self._parse_vmcoreinfo(desc)
                logger.info(f'VMCOREINFO parsed: {self.vmcoreinfo.os_release}')
            pos += 12 + namesz_padded + descsz_padded

    def _parse_vmcoreinfo(self, data: bytes) -> VmcoreInfo:
        info = VmcoreInfo()
        text = data.decode('ascii', errors='replace')
        for line in text.splitlines():
            line = line.strip()
            if not line or '=' not in line:
                continue
            info.raw_lines.append(line)
            key, _, val = line.partition('=')
            if key == 'OSRELEASE':
                info.os_release = val
                info.kernel_version = val
            elif key == 'PAGESIZE':
                try:
                    info.page_size = int(val)
                except ValueError:
                    pass
            elif key.startswith('SYMBOL(') and key.endswith(')'):
                sym = key[len('SYMBOL('):-1]
                try:
                    info.symbols[sym] = int(val, 16) if val.startswith('0x') else int(val)
                except ValueError:
                    pass
            elif key.startswith('NUMBER(') and key.endswith(')'):
                sym = key[len('NUMBER('):-1]
                try:
                    info.symbols[sym] = int(val, 16) if val.startswith('0x') else int(val)
                except ValueError:
                    pass
        return info

    def read_physical(self, phys_addr: int, size: int) -> bytes:
        for seg in self.segments:
            if seg.phys_start <= phys_addr < seg.phys_end:
                offset_in_seg = phys_addr - seg.phys_start
                file_off = seg.file_offset + offset_in_seg
                if file_off + size > self.size:
                    available = self.size - file_off
                    return self._read(file_off, max(0, available)).ljust(size, b'\x00')
                return self._read(file_off, size)
        return b'\x00' * size

    def read(self, offset: int, size: int) -> bytes:
        return self.read_physical(offset, size)

    def close(self) -> None:
        if self._mmap is not None:
            self._mmap.close()
        if self._f is not None:
            self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def to_summary(self) -> dict:
        return {'format': self.format, 'size': self.size, 'segments': len(self.segments), 'max_physical': hex(self.max_physical), 'vmcoreinfo': self.vmcoreinfo.to_dict() if self.vmcoreinfo else None}
__all__ = ['LinuxKdumpParser', 'VmcoreInfo', 'KdumpSegment', 'KDUMP_MAGIC', 'VMCOREINFO_MAGIC', 'ELF_MAGIC']
