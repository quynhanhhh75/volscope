from __future__ import annotations
import struct
import mmap
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
logger = logging.getLogger('volscope.parser.minidump')
MINIDUMP_SIGNATURE = 1347241037
MiniDumpNormal = 1
MiniDumpWithFullMemory = 2
MiniDumpWithUnloadedModules = 4
MiniDumpWithProcessThreadData = 8
MiniDumpWithThreadInfo = 16
MiniDumpFilterMemory = 32
MiniDumpScanMemory = 64
MiniDumpWithUnloadedModules_V2 = 128
MiniDumpWithProcessThreadData_V2 = 256
MiniDumpFilterWritePathsMemory = 512
MiniDumpWithHandleData_V2 = 1024
MiniDumpWithFullMemoryInfo = 2048
MiniDumpWithThreadInfoEx = 4096
MiniDumpWithCodeSegs = 8192
MiniDumpWithoutAuxiliaryState = 16384
MiniDumpWithFullAuxiliaryState = 32768
MiniDumpWithPrivateWriteCopyMemory = 131072
MiniDumpIgnoreInaccessibleMemory = 262144
MiniDumpWithTokenInformation = 524288
MiniDumpWithModuleHeaders = 1048576
MiniDumpFilterTriage = 2097152
MiniDumpWithAvrCorruptStacks = 4194304
MINIDUMP_TYPE_NAMES = {1: 'MiniDumpNormal', 2: 'MiniDumpWithFullMemory', 4: 'MiniDumpWithUnloadedModules', 8: 'MiniDumpWithProcessThreadData', 16: 'MiniDumpWithThreadInfo', 32: 'MiniDumpFilterMemory', 64: 'MiniDumpScanMemory', 128: 'MiniDumpWithUnloadedModules_V2', 256: 'MiniDumpWithProcessThreadData_V2', 512: 'MiniDumpFilterWritePathsMemory', 1024: 'MiniDumpWithHandleData_V2', 2048: 'MiniDumpWithFullMemoryInfo', 4096: 'MiniDumpWithThreadInfoEx', 8192: 'MiniDumpWithCodeSegs', 16384: 'MiniDumpWithoutAuxiliaryState', 32768: 'MiniDumpWithFullAuxiliaryState', 131072: 'MiniDumpWithPrivateWriteCopyMemory', 262144: 'MiniDumpIgnoreInaccessibleMemory', 524288: 'MiniDumpWithTokenInformation', 1048576: 'MiniDumpWithModuleHeaders', 2097152: 'MiniDumpFilterTriage', 4194304: 'MiniDumpWithAvrCorruptStacks', 8388608: 'MiniDumpDumpMerged', 16777216: 'MiniDumpIgnoreInaccessibleMemory_V2'}
STREAM_TYPES = {0: 'UnusedStream', 1: 'ReservedStream0', 2: 'ReservedStream1', 3: 'ThreadListStream', 4: 'ModuleListStream', 5: 'MemoryListStream', 6: 'ExceptionStream', 7: 'SystemInfoStream', 8: 'ThreadExListStream', 9: 'Memory64ListStream', 10: 'CommentStreamA', 11: 'CommentStreamW', 12: 'HandleDataStream', 13: 'FunctionTableStream', 14: 'UnloadedModuleListStream', 15: 'MiscInfoStream', 16: 'MemoryInfoListStream', 17: 'ThreadInformationListStream', 18: 'HandleOperationListStream', 19: 'TokenStream (legacy)', 20: 'JavaScriptDataStream', 21: 'SystemMemoryInfoStream', 22: 'ProcessVmCountersStream', 23: 'IptTraceStream', 24: 'ThreadNamesStream', 25: 'ceStreamNull', 26: 'ceStreamSystemInfo', 27: 'ceStreamException', 28: 'ceStreamModuleList', 29: 'ceStreamProcessList', 30: 'ceStreamThreadList', 31: 'ceStreamThreadContextList', 32: 'ceStreamThreadWOW64ContextList', 33: 'ceStreamMemoryList', 34: 'ceStreamMemory64List', 35: 'ceStreamModuleInfo', 36: 'ceStreamThreadInfo', 37: 'ceStreamProcessInfo', 38: 'ceStreamExceptionStream', 39: 'ceStreamSystemPerformance', 40: 'ceStreamProcessPerformance', 41: 'ceStreamThreadPerformance', 42: 'ceStreamExtendedThreadInfo', 43: 'TokenStream', 44: 'ceStreamModuleExtendedInfo', 45: 'ProcessSnapshotInfoStream', 46: 'ceStreamUnloadedModuleInfo', 47: 'MemoryProtectionInfoStream', 48: 'ThreadExtendedInfoStream', 49: 'ceStreamProcessExtendedInfo', 50: 'ceStreamThreadExtendedInfo', 51: 'ceStreamProcessSnapshotInfo', 52: 'ceStreamThreadSnapshotInfo', 53: 'Memory64ListStream_V2', 54: 'ProcessVmReadAccessStream', 55: 'UnloadedModuleListStream_V2'}
PROCESSOR_ARCHITECTURE = {0: 'x86 (Intel)', 5: 'ARM', 6: 'IA64', 9: 'AMD64 (x64)', 12: 'ARM64'}
PLATFORM_ID = {0: 'Win32s', 1: 'Win32 Windows', 2: 'Win32 NT', 3: 'Win32 CE'}

@dataclass
class MinidumpHeader:
    signature: int
    version: int
    number_of_streams: int
    stream_directory_rva: int
    checksum: int
    time_date_stamp: int
    flags: int

    @property
    def is_valid(self) -> bool:
        return self.signature == MINIDUMP_SIGNATURE

    @property
    def flag_names(self) -> list[str]:
        names = []
        for bit, name in MINIDUMP_TYPE_NAMES.items():
            if self.flags & bit:
                names.append(name)
        return names

@dataclass
class MinidumpStream:
    stream_type: int
    stream_type_name: str
    data_size: int
    rva: int

@dataclass
class MinidumpMemoryRange:
    start_of_memory_range: int
    data_size: int
    file_offset: int

    @property
    def end_of_memory_range(self) -> int:
        return self.start_of_memory_range + self.data_size

@dataclass
class MinidumpModule:
    base_of_image: int
    size_of_image: int
    checksum: int
    time_date_stamp: int
    module_name_rva: int
    version_info: dict = field(default_factory=dict)
    name: str = ''

@dataclass
class MinidumpThread:
    thread_id: int
    suspend_count: int
    priority_class: int
    priority: int
    teb: int
    stack_start_of_memory_range: int
    stack_data_size: int
    stack_file_offset: int
    context_file_offset: int = 0
    context_size: int = 0
    name: str = ''

@dataclass
class MinidumpSystemInfo:
    processor_architecture: int
    processor_level: int
    processor_revision: int
    number_of_processors: int
    product_type: int
    major_version: int
    minor_version: int
    build_number: int
    platform_id: int
    csd_version_rva: int
    suite_mask: int

    @property
    def arch_name(self) -> str:
        return PROCESSOR_ARCHITECTURE.get(self.processor_architecture, f'Unknown({self.processor_architecture})')

    @property
    def platform_name(self) -> str:
        return PLATFORM_ID.get(self.platform_id, f'Unknown({self.platform_id})')

    @property
    def os_version(self) -> str:
        return f'Windows {self.major_version}.{self.minor_version} build {self.build_number}'

@dataclass
class MinidumpMiscInfo:
    size_of_info: int
    process_id: int
    process_create_time: int
    process_user_time: int
    process_kernel_time: int

@dataclass
class MinidumpHandle:
    handle: int
    type_name_rva: int
    object_name_rva: int
    attributes: int = 0
    granted_access: int = 0
    handle_count: int = 0
    pointer_count: int = 0
    type_name: str = ''
    object_name: str = ''

@dataclass
class MinidumpException:
    thread_id: int
    alignment: int
    exception_code: int
    exception_flags: int
    exception_record: int
    exception_address: int
    number_parameters: int
    unused_alignment: int
    exception_information: list[int] = field(default_factory=list)

class MiniDumpParser:

    def __init__(self, path: str):
        self.path = Path(path)
        if not self.path.exists():
            raise FileNotFoundError(f'MiniDump not found: {self.path}')
        self.size = self.path.stat().st_size
        self._f = open(self.path, 'rb')
        try:
            self._mmap = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)
        except (mmap.error, ValueError):
            self._mmap = None
        self.header: Optional[MinidumpHeader] = None
        self.streams: list[MinidumpStream] = []
        self.threads: list[MinidumpThread] = []
        self.modules: list[MinidumpModule] = []
        self.memory_ranges: list[MinidumpMemoryRange] = []
        self.system_info: Optional[MinidumpSystemInfo] = None
        self.misc_info: Optional[MinidumpMiscInfo] = None
        self.handles: list[MinidumpHandle] = []
        self.unloaded_modules: list[tuple] = []
        self.memory_info: list[dict] = []
        self.exception: Optional[MinidumpException] = None
        self.thread_names: dict[int, str] = {}
        self._parse()

    def _read(self, offset: int, size: int) -> bytes:
        if offset + size > self.size:
            return b'\x00' * size
        if self._mmap is not None:
            return bytes(self._mmap[offset:offset + size])
        self._f.seek(offset)
        return self._f.read(size)

    def _u8(self, off):
        return self._read(off, 1)[0]

    def _u16(self, off):
        return struct.unpack('<H', self._read(off, 2))[0]

    def _u32(self, off):
        return struct.unpack('<I', self._read(off, 4))[0]

    def _u64(self, off):
        return struct.unpack('<Q', self._read(off, 8))[0]

    def _read_string(self, rva: int) -> str:
        if rva == 0:
            return ''
        length = self._u32(rva)
        if length == 0 or length > 65536:
            return ''
        data = self._read(rva + 4, length)
        try:
            return data.decode('utf-16-le', errors='replace').rstrip('\x00')
        except Exception:
            return ''

    def _parse(self) -> None:
        h_data = self._read(0, 32)
        if len(h_data) < 32:
            raise ValueError('File too small to be a MiniDump')
        signature, version, num_streams, stream_dir_rva, checksum, timestamp = struct.unpack('<IIIIII', h_data[:24])
        flags = struct.unpack('<Q', h_data[24:32])[0]
        self.header = MinidumpHeader(signature=signature, version=version, number_of_streams=num_streams, stream_directory_rva=stream_dir_rva, checksum=checksum, time_date_stamp=timestamp, flags=flags)
        if signature != MINIDUMP_SIGNATURE:
            raise ValueError(f'Not a MiniDump: signature=0x{signature:x} (expected 0x{MINIDUMP_SIGNATURE:x})')
        logger.info(f"MiniDump: {self.header.number_of_streams} streams, flags={'|'.join(self.header.flag_names)}")
        self.streams = []
        for i in range(num_streams):
            off = stream_dir_rva + i * 12
            stream_type, data_size, data_rva = struct.unpack('<III', self._read(off, 12))
            self.streams.append(MinidumpStream(stream_type=stream_type, stream_type_name=STREAM_TYPES.get(stream_type, f'Unknown({stream_type})'), data_size=data_size, rva=data_rva))
        self._parse_thread_list()
        self._parse_module_list()
        self._parse_memory64_list()
        self._parse_system_info()
        self._parse_misc_info()
        self._parse_handle_data()
        self._parse_unloaded_module_list()
        self._parse_memory_info_list()
        self._parse_thread_names()
        self._parse_exception()
        logger.info(f'Parsed: {len(self.threads)} threads, {len(self.modules)} modules, {len(self.memory_ranges)} memory ranges, {len(self.handles)} handles')

    def _parse_thread_list(self) -> None:
        stream = self._find_stream(3)
        if stream is None:
            return
        num_threads = self._u32(stream.rva)
        for i in range(num_threads):
            off = stream.rva + 4 + i * 48
            if off + 48 > self.size:
                break
            data = self._read(off, 48)
            if len(data) < 48:
                break
            tid, susp, pclass, prio, teb = struct.unpack('<IIIIQ', data[:24])
            stack_start, stack_size = struct.unpack('<QI', data[24:36])
            stack_file_off = struct.unpack('<I', data[36:40])[0]
            self.threads.append(MinidumpThread(thread_id=tid, suspend_count=susp, priority_class=pclass, priority=prio, teb=teb, stack_start_of_memory_range=stack_start, stack_data_size=stack_size, stack_file_offset=stack_file_off))

    def _parse_module_list(self) -> None:
        stream = self._find_stream(4)
        if stream is None:
            return
        num_modules = self._u32(stream.rva)
        for i in range(num_modules):
            off = stream.rva + 4 + i * 108
            if off + 108 > self.size:
                break
            base = self._u64(off)
            size = self._u32(off + 8)
            checksum = self._u32(off + 12)
            timestamp = self._u32(off + 16)
            name_rva = self._u32(off + 20)
            cv_data_size = self._u32(off + 76)
            cv_rva = self._u32(off + 80)
            name = self._read_string(name_rva) if name_rva else ''
            self.modules.append(MinidumpModule(base_of_image=base, size_of_image=size, checksum=checksum, time_date_stamp=timestamp, module_name_rva=name_rva, name=name))

    def _parse_memory64_list(self) -> None:
        stream = self._find_stream(9)
        if stream is None:
            return
        num_ranges = self._u64(stream.rva)
        base_rva = self._u64(stream.rva + 8)
        current_offset = base_rva
        for i in range(num_ranges):
            off = stream.rva + 16 + i * 16
            if off + 16 > self.size:
                break
            start_va = self._u64(off)
            data_size = self._u64(off + 8)
            if start_va == 0 or data_size == 0:
                continue
            self.memory_ranges.append(MinidumpMemoryRange(start_of_memory_range=start_va, data_size=data_size, file_offset=current_offset))
            current_offset += data_size

    def _parse_system_info(self) -> None:
        stream = self._find_stream(7)
        if stream is None:
            return
        if stream.rva + 56 > self.size:
            return
        arch = self._u16(stream.rva)
        level = self._u16(stream.rva + 2)
        revision = self._u16(stream.rva + 4)
        n_procs = self._u8(stream.rva + 6)
        prod_type = self._u8(stream.rva + 7)
        major = self._u32(stream.rva + 8)
        minor = self._u32(stream.rva + 12)
        build = self._u32(stream.rva + 16)
        plat_id = self._u32(stream.rva + 20)
        csd_rva = self._u32(stream.rva + 24)
        suite = self._u16(stream.rva + 28)
        self.system_info = MinidumpSystemInfo(processor_architecture=arch, processor_level=level, processor_revision=revision, number_of_processors=n_procs, product_type=prod_type, major_version=major, minor_version=minor, build_number=build, platform_id=plat_id, csd_version_rva=csd_rva, suite_mask=suite)

    def _parse_misc_info(self) -> None:
        stream = self._find_stream(15)
        if stream is None:
            return
        if stream.rva + 32 > self.size:
            return
        size_info = self._u32(stream.rva)
        pid = self._u32(stream.rva + 4)
        create_time = self._u32(stream.rva + 8)
        user_time = self._u32(stream.rva + 12)
        kernel_time = self._u32(stream.rva + 16)
        self.misc_info = MinidumpMiscInfo(size_of_info=size_info, process_id=pid, process_create_time=create_time, process_user_time=user_time, process_kernel_time=kernel_time)

    def _parse_handle_data(self) -> None:
        stream = self._find_stream(12)
        if stream is None:
            return
        size_hdr = self._u32(stream.rva)
        size_desc = self._u32(stream.rva + 4)
        num_desc = self._u32(stream.rva + 8)
        for i in range(num_desc):
            off = stream.rva + size_hdr + i * size_desc
            if off + size_desc > self.size:
                break
            handle = self._u64(off)
            type_rva = self._u32(off + 8)
            obj_rva = self._u32(off + 12)
            attrs = self._u32(off + 16)
            access = self._u32(off + 20)
            h_count = self._u32(off + 24)
            p_count = self._u32(off + 28)
            type_name = self._read_string(type_rva) if type_rva else ''
            obj_name = self._read_string(obj_rva) if obj_rva else ''
            self.handles.append(MinidumpHandle(handle=handle, type_name_rva=type_rva, object_name_rva=obj_rva, attributes=attrs, granted_access=access, handle_count=h_count, pointer_count=p_count, type_name=type_name, object_name=obj_name))

    def _parse_unloaded_module_list(self) -> None:
        stream = self._find_stream(14)
        if stream is None:
            return
        size_hdr = self._u32(stream.rva)
        size_entry = self._u32(stream.rva + 4)
        num = self._u32(stream.rva + 8)
        for i in range(num):
            off = stream.rva + size_hdr + i * size_entry
            if off + size_entry > self.size:
                break
            base = self._u64(off)
            size = self._u32(off + 8)
            checksum = self._u32(off + 12)
            timestamp = self._u32(off + 16)
            name_rva = self._u32(off + 20)
            name = self._read_string(name_rva) if name_rva else ''
            self.unloaded_modules.append((name, base, size, checksum, timestamp))

    def _parse_memory_info_list(self) -> None:
        stream = self._find_stream(16)
        if stream is None:
            return
        size_hdr = self._u32(stream.rva)
        size_entry = self._u32(stream.rva + 4)
        num_entries = self._u64(stream.rva + 8)
        for i in range(min(num_entries, 10000)):
            off = stream.rva + size_hdr + i * size_entry
            if off + size_entry > self.size:
                break
            base_addr = self._u64(off)
            alloc_base = self._u64(off + 8)
            alloc_protect = self._u32(off + 16)
            region_size = self._u64(off + 24)
            state = self._u32(off + 32)
            protect = self._u32(off + 36)
            mtype = self._u32(off + 40)
            self.memory_info.append({'base_address': base_addr, 'allocation_base': alloc_base, 'allocation_protect': alloc_protect, 'region_size': region_size, 'state': state, 'protect': protect, 'type': mtype})

    def _parse_thread_names(self) -> None:
        stream = self._find_stream(24)
        if stream is None:
            return
        if stream.rva + 8 > self.size:
            return
        num_names = self._u64(stream.rva)
        for i in range(num_names):
            off = stream.rva + 8 + i * 16
            if off + 16 > self.size:
                break
            tid = self._u32(off)
            name_rva = self._u64(off + 8)
            name = self._read_string(name_rva) if name_rva else ''
            if name:
                self.thread_names[tid] = name
        for t in self.threads:
            if t.thread_id in self.thread_names:
                t.name = self.thread_names[t.thread_id]

    def _parse_exception(self) -> None:
        stream = self._find_stream(6)
        if stream is None:
            return
        if stream.rva + 136 > self.size:
            return
        tid = self._u32(stream.rva)
        align = self._u32(stream.rva + 4)
        exc_code = self._u32(stream.rva + 8)
        exc_flags = self._u32(stream.rva + 12)
        exc_record = self._u64(stream.rva + 16)
        exc_addr = self._u64(stream.rva + 24)
        num_params = self._u32(stream.rva + 32)
        unused = self._u32(stream.rva + 36)
        params = []
        for i in range(min(num_params, 15)):
            params.append(self._u64(stream.rva + 40 + i * 8))
        self.exception = MinidumpException(thread_id=tid, alignment=align, exception_code=exc_code, exception_flags=exc_flags, exception_record=exc_record, exception_address=exc_addr, number_parameters=num_params, unused_alignment=unused, exception_information=params)

    def _find_stream(self, stream_type: int) -> Optional[MinidumpStream]:
        for s in self.streams:
            if s.stream_type == stream_type:
                return s
        return None

    def read(self, virtual_addr: int, size: int) -> bytes:
        for r in self.memory_ranges:
            if r.start_of_memory_range <= virtual_addr < r.end_of_memory_range:
                offset_in_range = virtual_addr - r.start_of_memory_range
                file_offset = r.file_offset + offset_in_range
                read_size = min(size, r.data_size - offset_in_range)
                if read_size <= 0:
                    break
                data = self._read(file_offset, read_size)
                if read_size < size:
                    return data + self.read(virtual_addr + read_size, size - read_size)
                return data
        return b'\x00' * size

    def read_physical(self, offset: int, size: int) -> bytes:
        return self._read(offset, size)

    def read_u8(self, va: int) -> int:
        return self.read(va, 1)[0]

    def read_u16(self, va: int) -> int:
        return struct.unpack('<H', self.read(va, 2))[0]

    def read_u32(self, va: int) -> int:
        return struct.unpack('<I', self.read(va, 4))[0]

    def read_u64(self, va: int) -> int:
        return struct.unpack('<Q', self.read(va, 8))[0]

    def read_wstring(self, va: int, max_len: int=256) -> str:
        data = self.read(va, max_len * 2)
        for i in range(0, len(data) - 1, 2):
            if data[i:i + 2] == b'\x00\x00':
                data = data[:i]
                break
        try:
            return data.decode('utf-16-le', errors='replace')
        except Exception:
            return ''

    def scan(self, pattern: bytes, step: int=1) -> 'Iterator[int]':
        import mmap as _mmap
        for r in self.memory_ranges:
            chunk_size = min(r.data_size, 16 * 1024 * 1024)
            for chunk_off in range(0, r.data_size, chunk_size - len(pattern)):
                real_size = min(chunk_size, r.data_size - chunk_off)
                if real_size <= 0:
                    break
                chunk = self._read(r.file_offset + chunk_off, real_size)
                idx = 0
                while True:
                    found = chunk.find(pattern, idx)
                    if found < 0:
                        break
                    yield (r.start_of_memory_range + chunk_off + found)
                    idx = found + 1

    def scan_both(self, pattern_str: str, step: int=1) -> 'Iterator[tuple[int, str]]':
        for offset in self.scan(pattern_str.encode('ascii', errors='replace'), step):
            yield (offset, 'ascii')
        for offset in self.scan(pattern_str.encode('utf-16-le'), step):
            yield (offset, 'utf-16')

    def read_string_at(self, va: int, max_len: int=256, encoding: str='ascii') -> str:
        if encoding == 'utf-16':
            data = self.read(va, max_len * 2)
            end = data.find(b'\x00\x00')
            if end > 0 and end % 2 == 0:
                data = data[:end]
            return data.decode('utf-16-le', errors='replace')
        else:
            data = self.read(va, max_len)
            end = data.find(b'\x00')
            if end > 0:
                data = data[:end]
            return data.decode('ascii', errors='replace')

    def scan_struct(self, pattern: bytes, step: int=4096):
        for r in self.memory_ranges:
            for offset in range(0, r.data_size, step):
                if offset + len(pattern) > r.data_size:
                    break
                chunk = self._read(r.file_offset + offset, len(pattern))
                if chunk == pattern:
                    yield (r.start_of_memory_range + offset)

    def close(self) -> None:
        if self._mmap is not None:
            self._mmap.close()
        if self._f is not None:
            self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
__all__ = ['MiniDumpParser', 'MinidumpHeader', 'MinidumpStream', 'MinidumpMemoryRange', 'MinidumpModule', 'MinidumpThread', 'MinidumpSystemInfo', 'MinidumpMiscInfo', 'MinidumpHandle', 'MinidumpException', 'MINIDUMP_SIGNATURE', 'STREAM_TYPES', 'MINIDUMP_TYPE_NAMES']
