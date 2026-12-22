from __future__ import annotations
import struct
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional
logger = logging.getLogger('volscope.parser.kernel_dump')
DUMP_HEADER_SIGNATURE = 1162297680
VALID_DUMP_64 = 875976004
SIGNATURE_PAGE = 1346455365
VALID_DUMP_LEGACY = 1347245380
DUMP_TYPE_FULL = 1
DUMP_TYPE_KERNEL = 2
DUMP_TYPE_MINI = 4
DUMP_TYPE_BMP = 5
DUMP_TYPE_LIVE_KERNEL_BITMAP = 6
DUMP_TYPE_KERNEL_MEMORY = 8
DUMP_TYPE_KERNEL_AND_USER = 9
DUMP_TYPE_COMPLETE = 10
IMAGE_FILE_MACHINE_I386 = 332
IMAGE_FILE_MACHINE_AMD64 = 34404
IMAGE_FILE_MACHINE_ARM = 448
IMAGE_FILE_MACHINE_ARM64 = 43620
DUMP_TYPE_NAMES = {DUMP_TYPE_FULL: 'FullDump', DUMP_TYPE_KERNEL: 'KernelDump', DUMP_TYPE_MINI: 'MiniDump', DUMP_TYPE_BMP: 'BMPDump', DUMP_TYPE_LIVE_KERNEL_BITMAP: 'LiveKernelBitmapDump', DUMP_TYPE_KERNEL_MEMORY: 'KernelMemoryDump', DUMP_TYPE_KERNEL_AND_USER: 'KernelAndUserMemoryDump', DUMP_TYPE_COMPLETE: 'CompleteMemoryDump'}
PAGE_SIZE = 4096
DUMP_HEADER_SIZE = 8192
BMP_SIGNATURE_SDMP = 1347241043
BMP_SIGNATURE_FDMP = 1347241030
BMP_VALID_DUMP = 1347245380
RDMP_MARKER = 64
RDMP_SIGNATURE = 1347241042
RDMP_VALID_DUMP = 1347245380

@dataclass
class BugCheckInfo:
    code: int = 0
    parameters: list[int] = field(default_factory=list)

    @property
    def name(self) -> str:
        names = {25: 'BAD_POOL_HEADER', 30: 'KMODE_EXCEPTION_NOT_HANDLED', 59: 'SYSTEM_SERVICE_EXCEPTION', 80: 'PAGE_FAULT_IN_NONPAGED_AREA', 123: 'INACCESSIBLE_BOOT_DEVICE', 126: 'SYSTEM_THREAD_EXCEPTION_NOT_HANDLED', 142: 'KERNEL_MODE_EXCEPTION_NOT_HANDLED', 159: 'DRIVER_POWER_STATE_FAILURE', 10: 'IRQL_NOT_LESS_OR_EQUAL', 209: 'DRIVER_IRQL_NOT_LESS_OR_EQUAL', 234: 'THREAD_STUCK_IN_DEVICE_DRIVER', 256: 'MANUALLY_INITIATED_CRASH', 194: 'BAD_POOL_CALLER', 196: 'DRIVER_VERIFIER_DETECTED_VIOLATION', 197: 'DRIVER_CORRUPTED_EXPOOL', 204: 'PAGE_FAULT_IN_NONPAGED_AREA', 208: 'WDF_VIOLATION', 226: 'MANUALLY_INITIATED_CRASH', 265: 'CRITICAL_STRUCTURE_CORRUPTION', 307: 'DPC_WATCHDOG_VIOLATION'}
        return names.get(self.code, f'BUGCHECK_0x{self.code:X}')

    def to_dict(self) -> dict:
        return {'code': f'0x{self.code:X}', 'name': self.name, 'parameters': [f'0x{p:X}' for p in self.parameters]}

@dataclass
class PhysicalMemoryRun:
    base_page: int
    page_count: int

    @property
    def start_phys(self) -> int:
        return self.base_page * PAGE_SIZE

    @property
    def end_phys(self) -> int:
        return (self.base_page + self.page_count) * PAGE_SIZE

    def to_dict(self) -> dict:
        return {'base_page': self.base_page, 'page_count': self.page_count, 'start_phys': hex(self.start_phys), 'end_phys': hex(self.end_phys)}

@dataclass
class PhysicalMemoryDescriptor:
    number_of_runs: int
    number_of_pages: int
    runs: list[PhysicalMemoryRun] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {'number_of_runs': self.number_of_runs, 'number_of_pages': self.number_of_pages, 'runs': [r.to_dict() for r in self.runs]}

@dataclass
class BmpHeader64:
    signature: int = 0
    valid_dump: int = 0
    first_page: int = 0
    total_present_pages: int = 0
    pages: int = 0

    @property
    def is_valid(self) -> bool:
        return self.signature in (BMP_SIGNATURE_SDMP, BMP_SIGNATURE_FDMP) and self.valid_dump == BMP_VALID_DUMP

    @property
    def bitmap_size_bytes(self) -> int:
        return (self.pages + 7) // 8

    def to_dict(self) -> dict:
        return {'signature': hex(self.signature), 'valid_dump': hex(self.valid_dump), 'first_page_offset': hex(self.first_page), 'total_present_pages': self.total_present_pages, 'pages': self.pages, 'bitmap_size_bytes': self.bitmap_size_bytes, 'is_valid': self.is_valid}

@dataclass
class RdmpHeader64:
    marker: int = 0
    signature: int = 0
    valid_dump: int = 0
    metadata_size: int = 0
    first_page_offset: int = 0
    total_pages: int = 0
    bitmap: bytes = b''
    pages_present: int = 0

    @property
    def is_valid(self) -> bool:
        return self.marker == RDMP_MARKER and self.signature == RDMP_SIGNATURE and (self.valid_dump == RDMP_VALID_DUMP)

    @property
    def bitmap_size_bytes(self) -> int:
        return (self.total_pages + 7) // 8 if self.total_pages else len(self.bitmap)

    def to_dict(self) -> dict:
        return {'marker': hex(self.marker), 'signature': hex(self.signature), 'valid_dump': hex(self.valid_dump), 'metadata_size': hex(self.metadata_size), 'first_page_offset': hex(self.first_page_offset), 'total_pages': self.total_pages, 'pages_present': self.pages_present, 'bitmap_size_bytes': self.bitmap_size_bytes, 'is_valid': self.is_valid}

@dataclass
class KdDebuggerDataBlock:
    kern_base: int = 0
    ps_loaded_module_list: int = 0
    ps_active_process_head: int = 0
    ps_loaded_module_count: int = 0
    ps_active_process_count: int = 0
    ps_idle_process: int = 0
    psp_cid_table: int = 0
    mm_pfn_database: int = 0
    size_of_eprocess: int = 0
    size_of_ethread: int = 0
    size_of_peb: int = 0
    size_of_teb: int = 0
    raw_bytes: bytes = b''
    is_present: bool = False

    def to_dict(self) -> dict:
        return {'kern_base': hex(self.kern_base), 'ps_loaded_module_list': hex(self.ps_loaded_module_list), 'ps_active_process_head': hex(self.ps_active_process_head), 'ps_loaded_module_count': self.ps_loaded_module_count, 'ps_active_process_count': self.ps_active_process_count, 'ps_idle_process': hex(self.ps_idle_process), 'psp_cid_table': hex(self.psp_cid_table), 'mm_pfn_database': hex(self.mm_pfn_database), 'size_of_eprocess': hex(self.size_of_eprocess) if self.size_of_eprocess else 0, 'size_of_ethread': hex(self.size_of_ethread) if self.size_of_ethread else 0, 'size_of_peb': hex(self.size_of_peb) if self.size_of_peb else 0, 'size_of_teb': hex(self.size_of_teb) if self.size_of_teb else 0, 'is_present': self.is_present}

@dataclass
class ContextRecord64:
    rax: int = 0
    rbx: int = 0
    rcx: int = 0
    rdx: int = 0
    rsi: int = 0
    rdi: int = 0
    rbp: int = 0
    rsp: int = 0
    r8: int = 0
    r9: int = 0
    r10: int = 0
    r11: int = 0
    r12: int = 0
    r13: int = 0
    r14: int = 0
    r15: int = 0
    rip: int = 0
    eflags: int = 0
    seg_cs: int = 0
    seg_ds: int = 0
    seg_es: int = 0
    seg_fs: int = 0
    seg_gs: int = 0
    seg_ss: int = 0
    dr0: int = 0
    dr1: int = 0
    dr2: int = 0
    dr3: int = 0
    dr6: int = 0
    dr7: int = 0
    context_flags: int = 0
    mxcsr: int = 0

    def to_dict(self) -> dict:
        return {'rax': hex(self.rax), 'rbx': hex(self.rbx), 'rcx': hex(self.rcx), 'rdx': hex(self.rdx), 'rsi': hex(self.rsi), 'rdi': hex(self.rdi), 'rbp': hex(self.rbp), 'rsp': hex(self.rsp), 'r8': hex(self.r8), 'r9': hex(self.r9), 'r10': hex(self.r10), 'r11': hex(self.r11), 'r12': hex(self.r12), 'r13': hex(self.r13), 'r14': hex(self.r14), 'r15': hex(self.r15), 'rip': hex(self.rip), 'eflags': hex(self.eflags), 'cs': hex(self.seg_cs), 'ds': hex(self.seg_ds), 'es': hex(self.seg_es), 'fs': hex(self.seg_fs), 'gs': hex(self.seg_gs), 'ss': hex(self.seg_ss), 'dr0': hex(self.dr0), 'dr1': hex(self.dr1), 'dr2': hex(self.dr2), 'dr3': hex(self.dr3), 'dr6': hex(self.dr6), 'dr7': hex(self.dr7), 'context_flags': hex(self.context_flags), 'mxcsr': hex(self.mxcsr)}

@dataclass
class ExceptionRecord64:
    exception_code: int = 0
    exception_flags: int = 0
    exception_record: int = 0
    exception_address: int = 0
    number_parameters: int = 0
    exception_information: list[int] = field(default_factory=list)

    @property
    def name(self) -> str:
        codes = {2147483651: 'STATUS_BREAKPOINT (int3)', 3221225477: 'STATUS_ACCESS_VIOLATION', 3221225501: 'STATUS_ILLEGAL_INSTRUCTION', 3221225622: 'STATUS_PRIVILEGED_INSTRUCTION', 3221225725: 'STATUS_STACK_OVERFLOW', 3221225620: 'STATUS_INTEGER_DIVIDE_BY_ZERO'}
        return codes.get(self.exception_code, f'0x{self.exception_code:X}')

    def to_dict(self) -> dict:
        return {'exception_code': hex(self.exception_code), 'name': self.name, 'exception_flags': self.exception_flags, 'exception_address': hex(self.exception_address), 'number_parameters': self.number_parameters, 'exception_information': [hex(p) for p in self.exception_information]}

@dataclass
class DumpHeader64:
    signature: int
    valid_dump: int
    major_version: int
    minor_version: int
    directory_table_base: int
    pfn_database: int
    ps_loaded_module_list: int
    ps_active_process_head: int
    machine_image_type: int
    number_processors: int
    bug_check: BugCheckInfo
    version_user: bytes = b''
    kd_debugger_data_block_ptr: int = 0
    physical_memory_block: PhysicalMemoryDescriptor = field(default_factory=lambda: PhysicalMemoryDescriptor(0, 0))
    context_record: Optional[ContextRecord64] = None
    exception_record: Optional[ExceptionRecord64] = None
    dump_type: int = 0
    required_dump_space: int = 0
    system_time: int = 0
    comment: str = ''
    system_up_time: int = 0
    mini_dump_fields: int = 0
    secondary_data_state: int = 0
    product_type: int = 0
    suite_mask: int = 0
    writer_status: int = 0
    kd_secondary_version: int = 0
    attributes: int = 0
    boot_id: int = 0
    bmp_header: Optional[BmpHeader64] = None
    rdmp_header: Optional[RdmpHeader64] = None
    kd_debugger_data: Optional[KdDebuggerDataBlock] = None

    @property
    def is_64bit(self) -> bool:
        return self.machine_image_type == IMAGE_FILE_MACHINE_AMD64

    @property
    def dump_type_name(self) -> str:
        return DUMP_TYPE_NAMES.get(self.dump_type, f'Unknown({self.dump_type})')

    def to_dict(self) -> dict:
        return {'signature': hex(self.signature), 'valid_dump': hex(self.valid_dump), 'machine_image_type': hex(self.machine_image_type), 'is_64bit': self.is_64bit, 'major_version': self.major_version, 'minor_version': self.minor_version, 'directory_table_base': hex(self.directory_table_base), 'pfn_database': hex(self.pfn_database), 'ps_loaded_module_list': hex(self.ps_loaded_module_list), 'ps_active_process_head': hex(self.ps_active_process_head), 'number_processors': self.number_processors, 'dump_type': self.dump_type, 'dump_type_name': self.dump_type_name, 'kd_debugger_data_block_ptr': hex(self.kd_debugger_data_block_ptr), 'system_time': self.system_time, 'system_up_time': self.system_up_time, 'comment': self.comment, 'bug_check': self.bug_check.to_dict(), 'physical_memory_block': self.physical_memory_block.to_dict() if self.physical_memory_block else None, 'bmp_header': self.bmp_header.to_dict() if self.bmp_header else None, 'rdmp_header': self.rdmp_header.to_dict() if self.rdmp_header else None, 'context_record': self.context_record.to_dict() if self.context_record else None, 'exception_record': self.exception_record.to_dict() if self.exception_record else None, 'kd_debugger_data': self.kd_debugger_data.to_dict() if self.kd_debugger_data else None}

class KernelDumpParser:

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
        self.header: Optional[DumpHeader64] = None
        self._bmp_bitmap: Optional[bytes] = None
        self._bmp_pages_present: set[int] = set()
        self._parse_header()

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

    def _parse_header(self) -> None:
        if self.size < DUMP_HEADER_SIZE:
            raise ValueError(f'File too small to be a kernel dump (size={self.size})')
        sig = self._u32(0)
        if sig not in (DUMP_HEADER_SIGNATURE, SIGNATURE_PAGE):
            raise ValueError(f'Invalid signature: {sig:#x} (expected {DUMP_HEADER_SIGNATURE:#x} or {SIGNATURE_PAGE:#x})')
        valid = self._u32(4)
        if valid not in (VALID_DUMP_64, VALID_DUMP_LEGACY):
            logger.warning(f'Unknown ValidDump: {valid:#x}')
        major = self._u32(8)
        minor = self._u32(12)
        dtb = self._u64(16)
        pfn = self._u64(24)
        ps_mod_list = self._u64(32)
        ps_active_proc = self._u64(40)
        machine_type = self._u32(48)
        num_proc = self._u32(52)
        bc_code = self._u32(56)
        bc_params = [self._u64(64), self._u64(72), self._u64(80), self._u64(88)]
        version_user = self._read(96, 32)
        kdblock_ptr = self._u64(128)
        pmb_off = 136
        num_runs = self._u32(pmb_off)
        num_pages = self._u64(pmb_off + 8)
        runs: list[PhysicalMemoryRun] = []
        for i in range(min(num_runs, 64)):
            base = self._u64(pmb_off + 16 + i * 16)
            count = self._u64(pmb_off + 16 + i * 16 + 8)
            if base == 0 and count == 0:
                break
            runs.append(PhysicalMemoryRun(base_page=base, page_count=count))
        ctx_record = None
        if self.size >= 840 + 1232:
            ctx_data = self._read(840, 1232)
            ctx_record = self._parse_context64(ctx_data)
        exc_record = None
        if self.size >= 3840 + 152:
            exc_data = self._read(3840, 152)
            exc_record = self._parse_exception_record(exc_data)
        dump_type = self._u32(3992)
        required_dump_space = self._u64(4000)
        sys_time = self._u64(4008)
        comment_off = 4016
        comment_raw = self._read(comment_off, 128)
        try:
            comment = comment_raw.rstrip(b'\x00').decode('ascii', errors='replace')
        except Exception:
            comment = ''
        sys_up_time = self._u64(4144)
        mini_dump_fields = self._u32(4152)
        sec_data_state = self._u32(4156)
        product_type = self._u32(4160)
        suite_mask = self._u32(4164)
        writer_status = self._u32(4168)
        kd_sec_ver = self._u8(4173)
        attributes = self._u32(4176)
        boot_id = self._u32(4180)
        bmp_header: Optional[BmpHeader64] = None
        rdmp_header: Optional[RdmpHeader64] = None
        if dump_type in (DUMP_TYPE_BMP, DUMP_TYPE_LIVE_KERNEL_BITMAP):
            bmp_sig = self._u32(8192)
            bmp_valid = self._u32(8196)
            bmp_first_page = self._u64(8224)
            bmp_total_present = self._u64(8232)
            bmp_pages = self._u64(8240)
            bmp_header = BmpHeader64(signature=bmp_sig, valid_dump=bmp_valid, first_page=bmp_first_page, total_present_pages=bmp_total_present, pages=bmp_pages)
            bitmap_size = (bmp_pages + 7) // 8
            if bitmap_size > 0 and 8248 + bitmap_size <= self.size:
                self._bmp_bitmap = self._read(8248, bitmap_size)
                self._bmp_pages_present = self._parse_bmp_bitmap(self._bmp_bitmap, bmp_pages)
                logger.info(f'BMP dump: {len(self._bmp_pages_present)} pages present out of {bmp_pages}')
            else:
                logger.warning(f'BMP bitmap size {bitmap_size} too large or out of bounds')
        elif dump_type in (DUMP_TYPE_KERNEL_MEMORY, DUMP_TYPE_KERNEL_AND_USER, DUMP_TYPE_COMPLETE):
            rdmp_marker = self._u32(8192)
            rdmp_sig = self._u32(8196)
            rdmp_valid = self._u32(8200)
            rdmp_unused = self._u32(8204)
            rdmp_meta_size = self._u64(8208)
            rdmp_first_page_off = self._u64(8216)
            if dump_type == DUMP_TYPE_COMPLETE:
                rdmp_total_pages = self._u64(8224)
            elif dump_type == DUMP_TYPE_KERNEL_AND_USER:
                rdmp_total_pages = self._u64(8224)
            elif num_pages > 0 and num_pages < 4294967296:
                rdmp_total_pages = num_pages
            else:
                rdmp_total_pages = (self.size - 8240) // 4096
            rdmp_header = RdmpHeader64(marker=rdmp_marker, signature=rdmp_sig, valid_dump=rdmp_valid, metadata_size=rdmp_meta_size, first_page_offset=rdmp_first_page_off, total_pages=rdmp_total_pages)
            bitmap_size = (rdmp_total_pages + 7) // 8
            if bitmap_size > 0 and 8240 + bitmap_size <= self.size:
                self._bmp_bitmap = self._read(8240, bitmap_size)
                self._bmp_pages_present = self._parse_bmp_bitmap(self._bmp_bitmap, rdmp_total_pages)
                rdmp_header.bitmap = self._bmp_bitmap
                rdmp_header.pages_present = len(self._bmp_pages_present)
                logger.info(f'RDMP dump: type={DUMP_TYPE_NAMES.get(dump_type)}, marker={rdmp_marker:#x}, sig={rdmp_sig:#x}, valid={rdmp_valid:#x}, first_page={rdmp_first_page_off:#x}, meta_size={rdmp_meta_size:#x}, total_pages={rdmp_total_pages}, present={len(self._bmp_pages_present)}')
            else:
                logger.warning(f'RDMP bitmap size {bitmap_size} too large or out of bounds')
            bmp_header = BmpHeader64(signature=rdmp_sig, valid_dump=rdmp_valid, first_page=rdmp_first_page_off, total_present_pages=len(self._bmp_pages_present), pages=rdmp_total_pages)
        self.header = DumpHeader64(signature=sig, valid_dump=valid, major_version=major, minor_version=minor, directory_table_base=dtb, pfn_database=pfn, ps_loaded_module_list=ps_mod_list, ps_active_process_head=ps_active_proc, machine_image_type=machine_type, number_processors=num_proc, bug_check=BugCheckInfo(code=bc_code, parameters=bc_params), version_user=version_user, kd_debugger_data_block_ptr=kdblock_ptr, physical_memory_block=PhysicalMemoryDescriptor(number_of_runs=num_runs, number_of_pages=num_pages, runs=runs), context_record=ctx_record, exception_record=exc_record, dump_type=dump_type, required_dump_space=required_dump_space, system_time=sys_time, comment=comment, system_up_time=sys_up_time, mini_dump_fields=mini_dump_fields, secondary_data_state=sec_data_state, product_type=product_type, suite_mask=suite_mask, writer_status=writer_status, kd_secondary_version=kd_sec_ver, attributes=attributes, boot_id=boot_id, bmp_header=bmp_header, rdmp_header=rdmp_header)
        logger.info(f'Kernel dump parsed: type={self.header.dump_type_name}, DTB={dtb:#x}, processors={num_proc}, bugcheck={bc_code:#x} ({self.header.bug_check.name}), system_time={sys_time}, kd_debugger_data_block_ptr={kdblock_ptr:#x}')

    def _parse_context64(self, data: bytes) -> ContextRecord64:
        if len(data) < 256:
            return ContextRecord64()
        u64 = lambda off: struct.unpack_from('<Q', data, off)[0]
        u32 = lambda off: struct.unpack_from('<I', data, off)[0]
        u16 = lambda off: struct.unpack_from('<H', data, off)[0]
        return ContextRecord64(rax=u64(120), rcx=u64(128), rdx=u64(136), rbx=u64(144), rsp=u64(152), rbp=u64(160), rsi=u64(168), rdi=u64(176), r8=u64(184), r9=u64(192), r10=u64(200), r11=u64(208), r12=u64(216), r13=u64(224), r14=u64(232), r15=u64(240), rip=u64(248), eflags=u32(68), context_flags=u32(48), mxcsr=u32(52), seg_cs=u16(56), seg_ds=u16(58), seg_es=u16(60), seg_fs=u16(62), seg_gs=u16(64), seg_ss=u16(66), dr0=u64(72), dr1=u64(80), dr2=u64(88), dr3=u64(96), dr6=u64(104), dr7=u64(112))

    def _parse_exception_record(self, data: bytes) -> ExceptionRecord64:
        if len(data) < 32:
            return ExceptionRecord64()
        u64 = lambda off: struct.unpack_from('<Q', data, off)[0]
        u32 = lambda off: struct.unpack_from('<I', data, off)[0]
        num_params = u32(24)
        return ExceptionRecord64(exception_code=u32(0), exception_flags=u32(4), exception_record=u64(8), exception_address=u64(16), number_parameters=num_params, exception_information=[u64(32 + i * 8) for i in range(min(num_params, 15))])

    def _parse_bmp_bitmap(self, bitmap: bytes, total_pages: int) -> set[int]:
        present: set[int] = set()
        for byte_idx in range(len(bitmap)):
            byte = bitmap[byte_idx]
            if byte == 0:
                continue
            for bit_idx in range(8):
                if byte & 1 << bit_idx:
                    page_idx = byte_idx * 8 + bit_idx
                    if page_idx >= total_pages:
                        return present
                    present.add(page_idx)
        return present

    def read_physical(self, phys_addr: int, size: int) -> bytes:
        if self.header is None:
            return b'\x00' * size
        if self.header.dump_type == DUMP_TYPE_FULL:
            return self._read_full(phys_addr, size)
        elif self.header.dump_type in (DUMP_TYPE_BMP, DUMP_TYPE_LIVE_KERNEL_BITMAP, DUMP_TYPE_KERNEL_MEMORY, DUMP_TYPE_KERNEL_AND_USER, DUMP_TYPE_COMPLETE):
            return self._read_bmp(phys_addr, size)
        elif self.header.dump_type == DUMP_TYPE_KERNEL:
            return self._read_kernel(phys_addr, size)
        else:
            logger.warning(f'Unsupported dump type {self.header.dump_type}')
            return b'\x00' * size

    def _read_full(self, phys_addr: int, size: int) -> bytes:
        file_offset = DUMP_HEADER_SIZE + phys_addr
        if file_offset + size > self.size:
            available = max(0, self.size - file_offset)
            return self._read(file_offset, available).ljust(size, b'\x00')
        return self._read(file_offset, size)

    def _read_kernel(self, phys_addr: int, size: int) -> bytes:
        return self._read_full(phys_addr, size)

    def _read_bmp(self, phys_addr: int, size: int) -> bytes:
        if not self._bmp_bitmap or self.header.bmp_header is None:
            return b'\x00' * size
        result = bytearray()
        remaining = size
        current = phys_addr
        while remaining > 0:
            page_idx = current // PAGE_SIZE
            offset_in_page = current % PAGE_SIZE
            read_size_in_page = min(remaining, PAGE_SIZE - offset_in_page)
            if page_idx not in self._bmp_pages_present:
                result += b'\x00' * read_size_in_page
            else:
                ordinal = sum((1 for p in self._bmp_pages_present if p < page_idx))
                first_page = self.header.bmp_header.first_page
                file_offset = first_page + ordinal * PAGE_SIZE
                if file_offset + offset_in_page + read_size_in_page > self.size:
                    result += b'\x00' * read_size_in_page
                else:
                    result += self._read(file_offset + offset_in_page, read_size_in_page)
            remaining -= read_size_in_page
            current += read_size_in_page
        return bytes(result)

    def read(self, phys_addr: int, size: int) -> bytes:
        return self.read_physical(phys_addr, size)

    def read_u8(self, offset: int) -> int:
        return self._u8(offset)

    def read_u16(self, offset: int) -> int:
        return self._u16(offset)

    def read_u32(self, offset: int) -> int:
        return self._u32(offset)

    def read_u64(self, offset: int) -> int:
        return self._u64(offset)

    def read_bytes(self, offset: int, size: int) -> bytes:
        return self.read_physical(offset, size)

    def parse_kd_debugger_data(self, vat=None) -> Optional[KdDebuggerDataBlock]:
        if self.header is None or self.header.kd_debugger_data_block_ptr == 0:
            return None
        kdblock_va = self.header.kd_debugger_data_block_ptr
        kdblock_data = b'\x00' * 512
        max_phys = 0
        if self.header.physical_memory_block and self.header.physical_memory_block.runs:
            max_phys = max((run.end_phys for run in self.header.physical_memory_block.runs))
        elif self.header.bmp_header:
            max_phys = self.header.bmp_header.pages * PAGE_SIZE
        if 4096 <= kdblock_va < max_phys and kdblock_va & 4095 == 0:
            kdblock_data = self.read_physical(kdblock_va, 512)
            logger.debug(f'KdDebuggerDataBlock: read directly from physical {kdblock_va:#x}')
        else:
            try:
                from volscope.windows.vat import WindowsVirtualAddressTranslator
            except ImportError:
                logger.warning('WindowsVirtualAddressTranslator not available')
                return None
            if vat is None:
                dtb = self.header.directory_table_base
                if dtb == 0:
                    logger.warning('DTB is 0 - cannot translate KdDebuggerDataBlock ptr')
                    return None
                vat = WindowsVirtualAddressTranslator(self, dtb)
            kdblock_data = vat.read_virt(kdblock_va, 512)
        if all((b == 0 for b in kdblock_data[:8])):
            logger.warning(f'KdDebuggerDataBlock at {kdblock_va:#x} is all zeros')
            return None
        u64 = lambda off: struct.unpack_from('<Q', kdblock_data, off)[0]
        u32 = lambda off: struct.unpack_from('<I', kdblock_data, off)[0]
        try:
            if kdblock_data[:4] == b'KDBG':
                ki_wait_never = struct.unpack_from('<Q', kdblock_data, 256)[0]
                ki_wait_always = struct.unpack_from('<Q', kdblock_data, 264)[0]
                if ki_wait_never or ki_wait_always:
                    from volscope.windows.kdbg_decrypt import decode_pointer
                    ps_active_head = decode_pointer(u64(16), ki_wait_never, ki_wait_always)
                    ps_loaded_list = decode_pointer(u64(24), ki_wait_never, ki_wait_always)
                    kdblock = KdDebuggerDataBlock(kern_base=u64(0), ps_loaded_module_list=ps_loaded_list, ps_active_process_head=ps_active_head, ps_loaded_module_count=u32(24), ps_active_process_count=u32(28), ps_idle_process=u64(32), psp_cid_table=u64(48), mm_pfn_database=u64(140), size_of_eprocess=u32(224), size_of_ethread=u32(228), size_of_peb=u32(236), size_of_teb=u32(240), raw_bytes=kdblock_data, is_present=True)
                    self.header.kd_debugger_data = kdblock
                    logger.info(f'KdDebuggerDataBlock (Win8+ encoded): PsActiveProcessHead={ps_active_head:#x}, PsLoadedModuleList={ps_loaded_list:#x}')
                    return kdblock
            kdblock = KdDebuggerDataBlock(kern_base=u64(0), ps_loaded_module_list=u64(8), ps_active_process_head=u64(16), ps_loaded_module_count=u32(24), ps_active_process_count=u32(28), ps_idle_process=u64(32), psp_cid_table=u64(48), mm_pfn_database=u64(140), size_of_eprocess=u32(224), size_of_ethread=u32(228), size_of_peb=u32(236), size_of_teb=u32(240), raw_bytes=kdblock_data, is_present=True)
            self.header.kd_debugger_data = kdblock
            logger.info(f'KdDebuggerDataBlock parsed: KernBase={kdblock.kern_base:#x}, PsLoadedModuleCount={kdblock.ps_loaded_module_count}, PsActiveProcessCount={kdblock.ps_active_process_count}, SizeOfEPROCESS={kdblock.size_of_eprocess:#x}')
            return kdblock
        except Exception as e:
            logger.warning(f'KdDebuggerDataBlock parse failed: {e}')
            return None

    def is_kd_debugger_enabled(self) -> bool:
        if self.header is None:
            return False
        if self.header.kd_debugger_data_block_ptr == 0:
            return False
        if self.header.kd_secondary_version != 0:
            return True
        kdblock = self.parse_kd_debugger_data()
        if kdblock and kdblock.is_present and (kdblock.kern_base != 0):
            return True
        return False

    def close(self) -> None:
        if self._mmap is not None:
            self._mmap.close()
        if self._f is not None:
            self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
__all__ = ['KernelDumpParser', 'DumpHeader64', 'BugCheckInfo', 'PhysicalMemoryDescriptor', 'PhysicalMemoryRun', 'ContextRecord64', 'ExceptionRecord64', 'KdDebuggerDataBlock', 'BmpHeader64', 'RdmpHeader64', 'DUMP_HEADER_SIGNATURE', 'VALID_DUMP_64', 'VALID_DUMP_LEGACY', 'SIGNATURE_PAGE', 'DUMP_TYPE_FULL', 'DUMP_TYPE_KERNEL', 'DUMP_TYPE_BMP', 'DUMP_TYPE_LIVE_KERNEL_BITMAP', 'DUMP_TYPE_KERNEL_MEMORY', 'DUMP_TYPE_KERNEL_AND_USER', 'DUMP_TYPE_COMPLETE', 'DUMP_TYPE_MINI', 'DUMP_TYPE_NAMES', 'BMP_SIGNATURE_SDMP', 'BMP_SIGNATURE_FDMP', 'BMP_VALID_DUMP', 'RDMP_MARKER', 'RDMP_SIGNATURE', 'RDMP_VALID_DUMP']
