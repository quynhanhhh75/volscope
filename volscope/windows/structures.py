from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any
KUSD_VIRTUAL_X64 = 18446734727860715520
KUSD_VIRTUAL_X86 = 4292804608
KUSD_PHYSICAL_X64 = 4292804608
KUSD_PHYSICAL_X86 = 4292804608
KUSD_OFFSETS = {'NtMajorVersion': 620, 'NtMinorVersion': 624, 'NtSystemRoot': 48, 'ProductType': 612, 'SuiteMask': 616, 'BuildNumber': 608, 'Architecture': 620, 'MajorVersion': 548, 'MinorVersion': 552, 'CmNtCSDVersion': 616, 'Cookie': 816}
EPROCESS_OFFSETS_WIN10_19041_X64 = {'Pcb': 0, 'DirectoryTableBase': 40, 'UniqueProcessId': 1080, 'ActiveProcessLinks': 1096, 'ImageFileName': 1448, 'InheritedFromUniqueProcessId': 1344, 'CreateTime': 1168, 'ExitTime': 1176, 'Peb': 1360, 'Vm': 144, 'Token': 1208, 'InMemoryOrderModuleList': None, 'ActiveThreads': 1528, 'ThreadListHead': 1504, 'ImagePathName': 1360, 'CommandLine': 1360, 'VadRoot': 2008, 'NumberOfPrivatePages': 1144, 'NumberOfPhysicalPages': 1152, 'BasePriority': 153, 'ThreadCount': 1408, 'Wow64Process': 1472}
EPROCESS_IMAGE_NAME_OFFSETS = {(10240, 'x64'): 1272, (10586, 'x64'): 1272, (14393, 'x64'): 1272, (15063, 'x64'): 1400, (16299, 'x64'): 1400, (17134, 'x64'): 1400, (17763, 'x64'): 1400, (18362, 'x64'): 1448, (18363, 'x64'): 1448, (19041, 'x64'): 1448, (19042, 'x64'): 1448, (19043, 'x64'): 1448, (19044, 'x64'): 1448, (19045, 'x64'): 1448, (20348, 'x64'): 1448, (22000, 'x64'): 1448, (22621, 'x64'): 1448, (22631, 'x64'): 1448, (18362, 'x86'): 736, (19041, 'x86'): 736, (7600, 'x86'): 372, (7601, 'x86'): 372, (9200, 'x86'): 564, (9600, 'x86'): 568}
EPROCESS_PID_OFFSETS = {(19041, 'x64'): 1080, (18362, 'x64'): 1080, (17763, 'x64'): 1080, (16299, 'x64'): 968, (15063, 'x64'): 968, (14393, 'x64'): 968, (7600, 'x86'): 180, (19041, 'x86'): 744}
EPROCESS_LINKS_OFFSETS = {(19041, 'x64'): 1096, (18362, 'x64'): 1096, (17763, 'x64'): 1096, (16299, 'x64'): 984, (15063, 'x64'): 984, (14393, 'x64'): 984, (7600, 'x86'): 184, (19041, 'x86'): 752}
PEB_OFFSETS_X64 = {'ProcessParameters': 32, 'ImageBaseAddress': 16, 'Ldr': 24, 'NumberOfProcessors': 100, 'OSBuildNumber': 288, 'OSMajorVersion': 280, 'OSMinorVersion': 284, 'OSPlatformId': 292}
PEB_OFFSETS_X86 = {'ProcessParameters': 16, 'ImageBaseAddress': 8, 'Ldr': 12, 'NumberOfProcessors': 56, 'OSBuildNumber': 168, 'OSMajorVersion': 164, 'OSMinorVersion': 168, 'OSPlatformId': 172}
PROCESS_PARAMS_OFFSETS_X64 = {'ImagePathName': 96, 'CommandLine': 112, 'CurrentDirectory': 56, 'DllPath': 48, 'Environment': 128, 'WindowTitle': 176, 'DesktopInfo': 192}
PROCESS_PARAMS_OFFSETS_X86 = {'ImagePathName': 56, 'CommandLine': 64, 'CurrentDirectory': 36, 'Environment': 72}
PEB_LDR_DATA_OFFSETS_X64 = {'InLoadOrderModuleList': 16, 'InMemoryOrderModuleList': 32, 'InInitializationOrderModuleList': 48}
LDR_DATA_TABLE_ENTRY_OFFSETS_X64 = {'InLoadOrderLinks': 0, 'InMemoryOrderLinks': 16, 'DllBase': 48, 'EntryPoint': 56, 'SizeOfImage': 64, 'FullDllName': 72, 'BaseDllName': 88, 'Flags': 104}
KPCR_X64_GS_BASE = 18446744071570456576
KPCR_X64_OFFSETS = {'CurrentProcess': 392, 'CurrentThread': 392, 'Idt': 56, 'Gdt': 64, 'Self': 24, 'Prcb': 384}
KPCR_X86_FS_BASE = 4292804608
PAGE_SIZE = 4096
PAGE_SHIFT = 12
PAGE_MASK = PAGE_SIZE - 1
PML4_ENTRIES = 512
PDP_ENTRIES = 512
PD_ENTRIES = 512
PT_ENTRIES = 512
PTE_PRESENT = 1 << 0
PTE_WRITE = 1 << 1
PTE_USER = 1 << 2
PTE_WRITE_THROUGH = 1 << 3
PTE_CACHE_DISABLE = 1 << 4
PTE_ACCESSED = 1 << 5
PTE_DIRTY = 1 << 6
PTE_LARGE_PAGE = 1 << 7
PTE_GLOBAL = 1 << 8
PTE_COPY_ON_WRITE = 1 << 9
PTE_PROTOTYPE = 1 << 10
PTE_TRANSITION = 1 << 11
PTE_PHYS_MASK_X64 = (1 << 52) - 1 & ~PAGE_MASK

@dataclass
class EProcessInfo:
    offset: int
    pid: int
    ppid: int
    name: str
    create_time: int
    exit_time: int
    directory_table_base: int
    peb_virtual: int
    thread_count: int
    handle_count: int
    is_wow64: bool
    active: bool

    def to_dict(self) -> dict:
        return {'offset': hex(self.offset), 'pid': self.pid, 'ppid': self.ppid, 'name': self.name, 'create_time': self.create_time, 'exit_time': self.exit_time, 'directory_table_base': hex(self.directory_table_base), 'peb_virtual': hex(self.peb_virtual), 'thread_count': self.thread_count, 'handle_count': self.handle_count, 'is_wow64': self.is_wow64, 'active': self.active}

@dataclass
class ModuleInfo:
    base: int
    size: int
    name: str
    full_path: str
    offset: int

    def to_dict(self) -> dict:
        return {'base': hex(self.base), 'size': self.size, 'name': self.name, 'full_path': self.full_path, 'offset': hex(self.offset)}

@dataclass
class KUserSharedData:
    major_version: int
    minor_version: int
    build_number: int
    nt_major: int
    nt_minor: int
    product_type: int
    architecture: int
    system_root: str
    suite_mask: int

    @property
    def windows_version(self) -> str:
        if self.nt_major == 10 and self.nt_minor == 0:
            if self.build_number >= 22000:
                return f'Windows 11 {self.build_number}'
            return f'Windows 10 {self.build_number}'
        if self.nt_major == 6 and self.nt_minor == 1:
            return 'Windows 7'
        if self.nt_major == 6 and self.nt_minor == 2:
            return 'Windows 8'
        if self.nt_major == 6 and self.nt_minor == 3:
            return 'Windows 8.1'
        return f'Windows NT {self.nt_major}.{self.nt_minor} (build {self.build_number})'

@dataclass
class WindowsProfile:
    build_number: int
    arch: str
    name: str = ''
    eproc_image_name: int = 0
    eproc_pid: int = 0
    eproc_links: int = 0
    eproc_ppid: int = 0
    eproc_create_time: int = 0
    eproc_exit_time: int = 0
    eproc_peb: int = 0
    eproc_dtb: int = 0
    eproc_wow64: int = 0
    eproc_threads: int = 0
    eproc_vad_root: int = 0
    peb_process_params: int = 0
    peb_ldr: int = 0
    peb_image_base: int = 0
    peb_os_build: int = 0
    pp_image_path: int = 0
    pp_command_line: int = 0
    ldr_in_load_order: int = 0
    ldr_entry_dll_base: int = 0
    ldr_entry_size: int = 0
    ldr_entry_full_name: int = 0
    ldr_entry_base_name: int = 0
    kpcr_self: int = 0
    kpcr_current_process: int = 0

    @classmethod
    def for_win10_19041_x64(cls) -> 'WindowsProfile':
        return cls(build_number=19041, arch='x64', name='Win10x64_19041', eproc_image_name=1448, eproc_pid=1080, eproc_links=1096, eproc_ppid=1344, eproc_create_time=1168, eproc_exit_time=1176, eproc_peb=1360, eproc_dtb=40, eproc_wow64=1472, eproc_threads=1528, eproc_vad_root=2008, peb_process_params=32, peb_ldr=24, peb_image_base=16, peb_os_build=288, pp_image_path=96, pp_command_line=112, ldr_in_load_order=16, ldr_entry_dll_base=48, ldr_entry_size=64, ldr_entry_full_name=72, ldr_entry_base_name=88, kpcr_self=24, kpcr_current_process=392)

    @classmethod
    def for_win10_18362_x64(cls) -> 'WindowsProfile':
        p = cls.for_win10_19041_x64()
        p.build_number = 18362
        p.name = 'Win10x64_18362'
        return p

    @classmethod
    def for_win10_17763_x64(cls) -> 'WindowsProfile':
        return cls(build_number=17763, arch='x64', name='Win10x64_17763', eproc_image_name=1400, eproc_pid=1080, eproc_links=1096, eproc_ppid=1312, eproc_create_time=1168, eproc_exit_time=1176, eproc_peb=1360, eproc_dtb=40, eproc_wow64=1464, eproc_threads=1480, eproc_vad_root=1992, peb_process_params=32, peb_ldr=24, peb_image_base=16, peb_os_build=288, pp_image_path=96, pp_command_line=112, ldr_in_load_order=16, ldr_entry_dll_base=48, ldr_entry_size=64, ldr_entry_full_name=72, ldr_entry_base_name=88)

    @classmethod
    def for_win10_14393_x64(cls) -> 'WindowsProfile':
        return cls(build_number=14393, arch='x64', name='Win10x64_14393', eproc_image_name=1272, eproc_pid=968, eproc_links=984, eproc_ppid=1088, eproc_create_time=1016, eproc_exit_time=1024, eproc_peb=1136, eproc_dtb=40, eproc_wow64=1240, peb_process_params=32, peb_ldr=24, pp_image_path=96, pp_command_line=112, ldr_in_load_order=16, ldr_entry_dll_base=48, ldr_entry_size=64, ldr_entry_full_name=72, ldr_entry_base_name=88)

    def to_dict(self) -> dict:
        return {'build_number': self.build_number, 'arch': self.arch, 'name': self.name, 'offsets': {'eproc_image_name': hex(self.eproc_image_name), 'eproc_pid': hex(self.eproc_pid), 'eproc_links': hex(self.eproc_links), 'eproc_ppid': hex(self.eproc_ppid), 'eproc_peb': hex(self.eproc_peb), 'eproc_dtb': hex(self.eproc_dtb)}}
PROFILES_BY_BUILD = {10240: WindowsProfile.for_win10_14393_x64, 10586: WindowsProfile.for_win10_14393_x64, 14393: WindowsProfile.for_win10_14393_x64, 15063: WindowsProfile.for_win10_17763_x64, 16299: WindowsProfile.for_win10_17763_x64, 17134: WindowsProfile.for_win10_17763_x64, 17763: WindowsProfile.for_win10_17763_x64, 18362: WindowsProfile.for_win10_18362_x64, 18363: WindowsProfile.for_win10_18362_x64, 19041: WindowsProfile.for_win10_19041_x64, 19042: WindowsProfile.for_win10_19041_x64, 19043: WindowsProfile.for_win10_19041_x64, 19044: WindowsProfile.for_win10_19041_x64, 19045: WindowsProfile.for_win10_19041_x64, 20348: WindowsProfile.for_win10_19041_x64, 22000: WindowsProfile.for_win10_19041_x64, 22621: WindowsProfile.for_win10_19041_x64, 22631: WindowsProfile.for_win10_19041_x64}

def get_profile_for_build(build: int, arch: str='x64') -> WindowsProfile | None:
    if arch != 'x64':
        return None
    factory = PROFILES_BY_BUILD.get(build)
    if factory is None:
        if build >= 19041:
            factory = WindowsProfile.for_win10_19041_x64
        elif build >= 18362:
            factory = WindowsProfile.for_win10_18362_x64
        elif build >= 17763:
            factory = WindowsProfile.for_win10_17763_x64
        else:
            factory = WindowsProfile.for_win10_14393_x64
    return factory()
__all__ = ['KUSD_OFFSETS', 'EPROCESS_OFFSETS_WIN10_19041_X64', 'EPROCESS_IMAGE_NAME_OFFSETS', 'EPROCESS_PID_OFFSETS', 'EPROCESS_LINKS_OFFSETS', 'PEB_OFFSETS_X64', 'PEB_OFFSETS_X86', 'PROCESS_PARAMS_OFFSETS_X64', 'PROCESS_PARAMS_OFFSETS_X86', 'PEB_LDR_DATA_OFFSETS_X64', 'LDR_DATA_TABLE_ENTRY_OFFSETS_X64', 'KPCR_X64_OFFSETS', 'PAGE_SIZE', 'PTE_PRESENT', 'PTE_WRITE', 'PTE_USER', 'EProcessInfo', 'ModuleInfo', 'KUserSharedData', 'WindowsProfile', 'PROFILES_BY_BUILD', 'get_profile_for_build']
