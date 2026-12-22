from __future__ import annotations
import io
import logging
import mmap
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional
from volscope.parser.kernel_dump import KernelDumpParser, DumpHeader64, BugCheckInfo, ContextRecord64, ExceptionRecord64, KdDebuggerDataBlock, DUMP_HEADER_SIGNATURE, VALID_DUMP_64, DUMP_TYPE_FULL, DUMP_TYPE_KERNEL, DUMP_TYPE_BMP, DUMP_TYPE_NAMES
logger = logging.getLogger('volscope.parser')

@dataclass
class DumpInfo:
    path: str
    size: int
    format: str
    arch: str = 'x64'
    base_offset: int = 0
    max_physical: int = 0

    def to_dict(self) -> dict:
        return {'path': self.path, 'size': self.size, 'format': self.format, 'arch': self.arch, 'base_offset': self.base_offset, 'max_physical': self.max_physical}

class MemoryParser:

    def __init__(self, path: str):
        self.path = Path(path)
        self.info = DumpInfo(path=str(self.path), size=0, format='raw')
        self._file = None
        self._mmap = None
        self._open()

    def _open(self) -> None:
        if not self.path.exists():
            raise FileNotFoundError(f'Memory dump does not exist: {self.path}')
        self.info.size = self.path.stat().st_size
        self.info.max_physical = self.info.size
        self._file = open(self.path, 'rb')
        try:
            self._mmap = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
            logger.debug(f"Memory dump mmap'd: {self.path} ({self.info.size} bytes)")
        except (mmap.error, ValueError) as e:
            logger.warning(f'mmap unavailable, use file I/O: {e}')
            self._mmap = None

    def read(self, offset: int, size: int) -> bytes:
        if offset < 0 or offset >= self.info.size:
            return b'\x00' * size
        end = min(offset + size, self.info.size)
        actual_size = end - offset
        if self._mmap is not None:
            data = bytes(self._mmap[offset:end])
        else:
            self._file.seek(offset)
            data = self._file.read(actual_size)
        if len(data) < size:
            data += b'\x00' * (size - len(data))
        return data

    def read_bytes(self, offset: int, size: int) -> bytes:
        return self.read(offset, size)

    def read_u8(self, offset: int) -> int:
        return struct.unpack('<B', self.read(offset, 1))[0]

    def read_u16(self, offset: int) -> int:
        return struct.unpack('<H', self.read(offset, 2))[0]

    def read_u32(self, offset: int) -> int:
        return struct.unpack('<I', self.read(offset, 4))[0]

    def read_u64(self, offset: int) -> int:
        return struct.unpack('<Q', self.read(offset, 8))[0]

    def read_u32_be(self, offset: int) -> int:
        return struct.unpack('>I', self.read(offset, 4))[0]

    def read_u64_be(self, offset: int) -> int:
        return struct.unpack('>Q', self.read(offset, 8))[0]

    def read_ptr(self, offset: int, arch: str='x64') -> int:
        if arch == 'x64':
            return self.read_u64(offset)
        return self.read_u32(offset)

    def read_string(self, offset: int, max_len: int=256, encoding: str='utf-8') -> str:
        data = self.read(offset, max_len)
        nul = data.find(b'\x00')
        if nul >= 0:
            data = data[:nul]
        try:
            return data.decode(encoding, errors='replace')
        except Exception:
            return data.hex()

    def read_wstring(self, offset: int, max_len: int=256) -> str:
        data = self.read(offset, max_len * 2)
        for i in range(0, len(data) - 1, 2):
            if data[i:i + 2] == b'\x00\x00':
                data = data[:i]
                break
        try:
            return data.decode('utf-16-le', errors='replace')
        except Exception:
            return data.hex()

    def scan(self, pattern: bytes, start: int=0, end: int | None=None, step: int=1) -> Iterator[int]:
        if end is None:
            end = self.info.size
        max_phys = getattr(self.info, 'max_physical', 0) or self.info.size
        end = min(end, max_phys)
        try:
            from volscope.fastscan import scan_pattern_numpy
            for hit in scan_pattern_numpy(self, pattern, start=start, end=end):
                yield hit
            return
        except ImportError:
            pass
        chunk_size = max(1024 * 1024, len(pattern) * 100)
        overlap = len(pattern) - 1
        pos = start
        last_chunk_end = b''
        while pos < end:
            chunk_end = min(pos + chunk_size, end)
            data = last_chunk_end + self.read(pos, chunk_end - pos)
            search_start = 0
            while True:
                idx = data.find(pattern, search_start)
                if idx < 0:
                    break
                offset_in_data = idx
                if offset_in_data < len(last_chunk_end):
                    search_start = idx + 1
                    continue
                real_offset = pos - len(last_chunk_end) + offset_in_data
                if real_offset >= end:
                    break
                yield real_offset
                search_start = idx + 1
            if chunk_end < end:
                last_chunk_end = data[-overlap:] if overlap > 0 else b''
            pos = chunk_end

    def scan_struct(self, signature: bytes, step: int=4096, start: int=0, end: int | None=None) -> Iterator[int]:
        if end is None:
            end = self.info.size
        pos = start
        while pos < end:
            chunk = self.read(pos, len(signature))
            if chunk == signature:
                yield pos
            pos += step

    def close(self) -> None:
        if self._mmap is not None:
            self._mmap.close()
        if self._file is not None:
            self._file.close()
        self._mmap = None
        self._file = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

class RawDumpParser(MemoryParser):

    def __init__(self, path: str):
        super().__init__(path)
        self.info.format = 'raw'
        if self.info.size < 1024 * 1024 * 1024:
            self.info.arch = 'x64'
        else:
            self.info.arch = 'x64'

class LimeDumpParser(MemoryParser):
    LIME_MAGIC = 1162692940

    def __init__(self, path: str):
        super().__init__(path)
        self.info.format = 'lime'
        self._segments: list[tuple[int, int, int]] = []
        self._parse_segments()

    def _parse_segments(self) -> None:
        pos = 0
        while pos < self.info.size:
            magic = self.read_u32(pos)
            if magic != self.LIME_MAGIC:
                break
            version = self.read_u32(pos + 4)
            start = self.read_u64(pos + 8)
            end = self.read_u64(pos + 16)
            segment_size = end - start
            file_offset = pos + 32
            self._segments.append((start, end, file_offset))
            logger.debug(f'Lime segment: {start:#x} - {end:#x} (size={segment_size:#x})')
            pos = file_offset + segment_size
        if self._segments:
            self.info.max_physical = self._segments[-1][1]
        logger.info(f'Lime dump has {len(self._segments)} segments, max_physical={self.info.max_physical:#x}')

    def read(self, offset: int, size: int) -> bytes:
        if not self._segments:
            return super().read(offset, size)
        for start, end, file_offset in self._segments:
            if start <= offset < end:
                in_seg_offset = offset - start
                in_file = file_offset + in_seg_offset
                return super().read(in_file, size)
        return b'\x00' * size

class DmpDumpParser(MemoryParser):
    DUMP_HEADER_SIGNATURE = 1346455365
    DUMP_VALID_DUMP = 1347245380

    def __init__(self, path: str):
        super().__init__(path)
        self.info.format = 'dmp'
        self._dtb: int = 0
        self._parsed_header = False
        self._parse_header()

    def _parse_header(self) -> None:
        if self.info.size < 8192:
            logger.warning('Dump too small to parse the .dmp header')
            return
        sig = self.read_u32(0)
        if sig != self.DUMP_HEADER_SIGNATURE:
            logger.warning(f'Invalid signature: {sig:#x} (expected {self.DUMP_HEADER_SIGNATURE:#x})')
            return
        valid = self.read_u32(4)
        if valid != self.DUMP_VALID_DUMP:
            logger.warning(f'Invalid ValidDump: {valid:#x}')
            return
        dump_type = self.read_u32(24) if self.info.size > 32 else 0
        logger.info(f'DMP type: {dump_type} (1=full, 2=summary)')
        if self.info.size > 4 * 1024 * 1024 * 1024:
            self.info.arch = 'x64'
            self._dtb = self.read_u64(136)
        else:
            self.info.arch = 'x86'
            self._dtb = self.read_u32(96)
        logger.info(f'DMP DirectoryTableBase: {self._dtb:#x}')
        self._parsed_header = True

    @property
    def directory_table_base(self) -> int:
        return self._dtb

def open_parser(path: str) -> MemoryParser:
    p = Path(path)
    suffix = p.suffix.lower().lstrip('.')
    try:
        with open(path, 'rb') as f:
            header_bytes = f.read(64)
    except FileNotFoundError as e:
        raise e
    except Exception:
        header_bytes = b''
    if suffix == 'lime' or header_bytes.startswith(b'LiME'):
        return LimeDumpParser(path)
    if header_bytes[:4] == b'MDMP' or header_bytes[:4] == b'PDMP':
        try:
            from volscope.parser.minidump import MiniDumpParser
            mdmp = MiniDumpParser(path)
            return _MiniDumpAdapter(mdmp)
        except Exception as e:
            logger.warning(f'MiniDumpParser failed: {e}')
    if suffix == 'dmp' or header_bytes[:4] == b'PAGE':
        try:
            parser = KernelDumpParser(path)
            return _KernelAdapter(parser)
        except Exception as e:
            logger.warning(f'KernelDumpParser failed ({e}) - fallback to legacy DmpDumpParser')
            parser = DmpDumpParser(path)
            if parser._parsed_header:
                return parser
            logger.warning('.dmp file but header does not match - falling back to RawDumpParser')
            return RawDumpParser(path)
    if header_bytes.startswith(b'KDUMP') or header_bytes.startswith(b'\x7fELF'):
        try:
            from volscope.parser.linux_kdump import LinuxKdumpParser
            return LinuxKdumpParser(path)
        except Exception as e:
            logger.warning(f'LinuxKdumpParser failed: {e}')
    if suffix in ('raw', 'bin', 'img', 'vmem', 'mem', 'physmem', ''):
        return RawDumpParser(path)
    return RawDumpParser(path)

class _KernelAdapter(MemoryParser):

    def __init__(self, kparser: KernelDumpParser):
        self._kparser = kparser
        self.path = kparser.path
        max_phys = kparser.size
        if kparser.header is not None:
            if kparser.header.rdmp_header is not None:
                max_phys = kparser.header.rdmp_header.total_pages * 4096
            elif kparser.header.bmp_header is not None:
                max_phys = kparser.header.bmp_header.pages * 4096
            elif kparser.header.physical_memory_block and kparser.header.physical_memory_block.runs:
                max_phys = max((run.end_phys for run in kparser.header.physical_memory_block.runs))
        self.info = DumpInfo(path=str(kparser.path), size=kparser.size, format='dmp', arch='x64' if kparser.header and kparser.header.is_64bit else 'x86', base_offset=8192, max_physical=max_phys)
        self._file = None
        self._mmap = None

    def read(self, offset: int, size: int) -> bytes:
        return self._kparser.read_physical(offset, size)

    def read_u8(self, offset: int) -> int:
        return self._kparser.read_physical(offset, 1)[0]

    def read_u16(self, offset: int) -> int:
        import struct
        return struct.unpack('<H', self._kparser.read_physical(offset, 2))[0]

    def read_u32(self, offset: int) -> int:
        import struct
        return struct.unpack('<I', self._kparser.read_physical(offset, 4))[0]

    def read_u64(self, offset: int) -> int:
        import struct
        return struct.unpack('<Q', self._kparser.read_physical(offset, 8))[0]

    def read_wstring(self, offset: int, max_len: int=256) -> str:
        data = self._kparser.read_physical(offset, max_len * 2)
        for i in range(0, len(data) - 1, 2):
            if data[i:i + 2] == b'\x00\x00':
                data = data[:i]
                break
        try:
            return data.decode('utf-16-le', errors='replace')
        except Exception:
            return data.hex()

    @property
    def header(self):
        return self._kparser.header

    def close(self) -> None:
        self._kparser.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

class _MiniDumpAdapter(MemoryParser):

    def __init__(self, mdmp):
        self._mdmp = mdmp
        self.path = mdmp.path
        max_phys = mdmp.size
        self.info = DumpInfo(path=str(mdmp.path), size=mdmp.size, format='minidump', arch='x64' if mdmp.system_info and mdmp.system_info.processor_architecture == 9 else 'x86', base_offset=0, max_physical=max_phys)
        self._file = None
        self._mmap = None

    def read(self, offset: int, size: int) -> bytes:
        return self._mdmp.read(offset, size)

    def read_u8(self, offset: int) -> int:
        return self._mdmp.read_u8(offset)

    def read_u16(self, offset: int) -> int:
        return self._mdmp.read_u16(offset)

    def read_u32(self, offset: int) -> int:
        return self._mdmp.read_u32(offset)

    def read_u64(self, offset: int) -> int:
        return self._mdmp.read_u64(offset)

    def read_wstring(self, offset: int, max_len: int=256) -> str:
        return self._mdmp.read_wstring(offset, max_len)

    def scan(self, pattern: bytes, step: int=1):
        yield from self._mdmp.scan(pattern, step)

    def scan_struct(self, pattern: bytes, step: int=4096):
        yield from self._mdmp.scan_struct(pattern, step)

    @property
    def mdmp(self):
        return self._mdmp

    @property
    def header(self):
        return None

    def close(self) -> None:
        self._mdmp.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
__all__ = ['MemoryParser', 'RawDumpParser', 'LimeDumpParser', 'DmpDumpParser', 'KernelDumpParser', 'DumpHeader64', 'BugCheckInfo', 'ContextRecord64', 'ExceptionRecord64', 'KdDebuggerDataBlock', '_KernelAdapter', '_MiniDumpAdapter', 'DumpInfo', 'open_parser']
