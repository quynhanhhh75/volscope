from __future__ import annotations
import logging
import re
import struct
from dataclasses import dataclass, field
from typing import Iterator, Optional
from volscope.parser import MemoryParser, DmpDumpParser
from volscope.windows.structures import KUSD_OFFSETS, KUSD_PHYSICAL_X64, EPROCESS_IMAGE_NAME_OFFSETS, EPROCESS_PID_OFFSETS, EPROCESS_LINKS_OFFSETS, WindowsProfile, EProcessInfo, ModuleInfo, KUserSharedData, get_profile_for_build
from volscope.windows.vat import WindowsVirtualAddressTranslator
logger = logging.getLogger('volscope.windows.runner')
KNOWN_PROCESS_NAMES = {'System', 'Idle', 'Registry', 'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe', 'svchost.exe', 'explorer.exe', 'taskhostw.exe', 'dwm.exe', 'spoolsv.exe', 'fontdrvhost.ex', 'SearchIndexer.', 'SearchProtocol', 'MsMpEng.exe', 'SecurityHealth', 'RuntimeBroker.', 'sihost.exe', 'ctfmon.exe', 'conhost.exe', 'wmiprvse.exe', 'dllhost.exe', 'mmc.exe', 'powershell.exe', 'cmd.exe', 'chrome.exe', 'firefox.exe', 'edge.exe', 'notepad.exe', 'calc.exe'}
PROC_NAME_RE = re.compile(b'^[\\x20-\\x7e]{1,15}\\x00')

class WindowsPluginRunner:

    def __init__(self, parser: MemoryParser, profile: WindowsProfile | None=None):
        self.parser = parser
        self.profile = profile or WindowsProfile.for_win10_19041_x64()
        self._kusd: KUserSharedData | None = None
        self._dtb: int = 0
        self._vat: WindowsVirtualAddressTranslator | None = None
        self._eprocess_list: list[EProcessInfo] | None = None

    def detect_kusd(self) -> KUserSharedData | None:
        if self._kusd is not None:
            return self._kusd
        candidates = [4292804608, 4284481536, 4282384384, 262144, 65536]
        for cand in candidates:
            if cand + 4096 > self.parser.info.max_physical:
                continue
            system_root = self.parser.read_wstring(cand + KUSD_OFFSETS['NtSystemRoot'], 260)
            if system_root and system_root.startswith('C:\\'):
                kusd = KUserSharedData(major_version=self.parser.read_u32(cand + KUSD_OFFSETS['MajorVersion']), minor_version=self.parser.read_u32(cand + KUSD_OFFSETS['MinorVersion']), build_number=self.parser.read_u32(cand + KUSD_OFFSETS['BuildNumber']), nt_major=self.parser.read_u32(cand + KUSD_OFFSETS['NtMajorVersion']), nt_minor=self.parser.read_u32(cand + KUSD_OFFSETS['NtMinorVersion']), product_type=self.parser.read_u32(cand + KUSD_OFFSETS['ProductType']), architecture=self.parser.read_u32(cand + KUSD_OFFSETS['Architecture']), system_root=system_root, suite_mask=self.parser.read_u32(cand + KUSD_OFFSETS['SuiteMask']))
                logger.info(f'KUSD found at {cand:#x}: {kusd.windows_version} (NtMajor={kusd.nt_major}, NtMinor={kusd.nt_minor}, Build={kusd.build_number})')
                self._kusd = kusd
                new_profile = get_profile_for_build(kusd.build_number, 'x64')
                if new_profile:
                    self.profile = new_profile
                    logger.info(f'Profile auto-selected: {self.profile.name}')
                return kusd
        logger.info('KUSD not at fixed offset, scanning...')
        page_size = 4096
        for offset in range(0, min(self.parser.info.max_physical, 64 * 1024 * 1024), page_size):
            sample = self.parser.read(offset + KUSD_OFFSETS['NtSystemRoot'], 12)
            if sample == b'C:\\Windows\x00\x00\x00\x00' or sample.startswith(b'C:\\'):
                system_root = self.parser.read_wstring(offset + KUSD_OFFSETS['NtSystemRoot'], 260)
                if system_root.startswith('C:\\'):
                    kusd = KUserSharedData(major_version=self.parser.read_u32(offset + KUSD_OFFSETS['MajorVersion']), minor_version=self.parser.read_u32(offset + KUSD_OFFSETS['MinorVersion']), build_number=self.parser.read_u32(offset + KUSD_OFFSETS['BuildNumber']), nt_major=self.parser.read_u32(offset + KUSD_OFFSETS['NtMajorVersion']), nt_minor=self.parser.read_u32(offset + KUSD_OFFSETS['NtMinorVersion']), product_type=self.parser.read_u32(offset + KUSD_OFFSETS['ProductType']), architecture=self.parser.read_u32(offset + KUSD_OFFSETS['Architecture']), system_root=system_root, suite_mask=self.parser.read_u32(offset + KUSD_OFFSETS['SuiteMask']))
                    if kusd.nt_major in (10, 6) and 0 < kusd.build_number < 100000:
                        logger.info(f'KUSD found via scan at {offset:#x}: {kusd.windows_version}')
                        self._kusd = kusd
                        new_profile = get_profile_for_build(kusd.build_number, 'x64')
                        if new_profile:
                            self.profile = new_profile
                        return kusd
        logger.warning('KUSER_SHARED_DATA not found - may not be a Windows dump')
        return None

    def find_dtb(self) -> int:
        if self._dtb:
            return self._dtb
        if isinstance(self.parser, DmpDumpParser) and self.parser.directory_table_base:
            dtb = self.parser.directory_table_base
            if self._validate_dtb(dtb):
                self._dtb = dtb
                logger.info(f'DTB from DMP header: {dtb:#x}')
                return dtb
        known_candidates = [4096, 1748992, 1597440, 1601536, 1740800, 1744896, 32768]
        for cand in known_candidates:
            if cand + 8 > self.parser.info.max_physical:
                continue
            if self._validate_dtb(cand):
                self._dtb = cand
                logger.info(f'DTB found at fixed offset: {cand:#x}')
                return cand
        candidates_tried = 0
        max_candidates = 100000
        step = 4096
        max_scan_offset = min(64 * 1024 * 1024, self.parser.info.max_physical)
        for offset in range(0, max_scan_offset, step):
            if candidates_tried >= max_candidates:
                break
            candidates_tried += 1
            if offset in known_candidates:
                continue
            pml4e0 = self.parser.read_u64(offset)
            if not pml4e0 & 1:
                continue
            phys_mask = (1 << 52) - 1 & ~4095
            pdpte_base = pml4e0 & phys_mask
            if pdpte_base + 8 > self.parser.info.max_physical:
                continue
            pdpte0 = self.parser.read_u64(pdpte_base)
            if not pdpte0 & 1:
                continue
            if self._validate_dtb(offset):
                self._dtb = offset
                logger.info(f'DTB found: {offset:#x} (after {candidates_tried} tries)')
                return offset
        logger.warning('No valid DTB found')
        return 0

    def _validate_dtb(self, dtb: int) -> bool:
        try:
            vat = WindowsVirtualAddressTranslator(self.parser, dtb)
            tr = vat.translate(18446734727860715520)
            if not tr.valid:
                return False
            data = self.parser.read(tr.physical_address, 4)
            if tr.physical_address + 48 + 200 > self.parser.info.max_physical:
                return False
            system_root = self.parser.read_wstring(tr.physical_address + 48, 260)
            return bool(system_root and system_root.startswith('C:\\'))
        except Exception:
            return False

    def get_vat(self) -> WindowsVirtualAddressTranslator | None:
        if self._vat is None:
            dtb = self.find_dtb()
            if not dtb:
                return None
            self._vat = WindowsVirtualAddressTranslator(self.parser, dtb)
        return self._vat

    def find_eprocess_list(self) -> list[EProcessInfo]:
        if self._eprocess_list is not None:
            return self._eprocess_list
        self._eprocess_list = self._scan_eprocess()
        return self._eprocess_list

    @staticmethod
    def _is_canonical(va: int) -> bool:
        if va == 0:
            return False
        if va < 1 << 47:
            return True
        top_bits = va >> 47 & 131071
        return top_bits == 0 or top_bits == 131071

    def _scan_eprocess(self) -> list[EProcessInfo]:
        found: dict[int, EProcessInfo] = {}
        p = self.profile
        step = 4096
        max_scan = min(self.parser.info.max_physical, 4 * 1024 * 1024 * 1024)
        candidates_tried = 0
        for offset in range(0, max_scan, step):
            candidates_tried += 1
            name_offset = offset + p.eproc_image_name
            if name_offset + 15 > self.parser.info.max_physical:
                break
            name_bytes = self.parser.read(name_offset, 15)
            nul_pos = name_bytes.find(b'\x00')
            if nul_pos == 0 or nul_pos == -1:
                continue
            name_part = name_bytes[:nul_pos]
            if not all((32 <= b < 127 for b in name_part)):
                continue
            if len(name_part) < 3:
                continue
            name = name_part.decode('ascii', errors='replace')
            pid = self.parser.read_u32(offset + p.eproc_pid)
            if pid == 0 or pid > 65535:
                continue
            ppid = self.parser.read_u32(offset + p.eproc_ppid)
            if ppid > 65535:
                continue
            links_offset = offset + p.eproc_links
            if links_offset + 16 > self.parser.info.max_physical:
                continue
            flink = self.parser.read_u64(links_offset)
            blink = self.parser.read_u64(links_offset + 8)
            if flink == 0 or blink == 0:
                continue
            if not self._is_canonical(flink):
                continue
            if not self._is_canonical(blink):
                continue
            create_time = self.parser.read_u64(offset + p.eproc_create_time)
            exit_time = self.parser.read_u64(offset + p.eproc_exit_time)
            if create_time > 1 and (create_time > 200000000000000000 or create_time < 100000000000000):
                create_time = 0
            if exit_time > 1 and (exit_time > 200000000000000000 or exit_time < 100000000000000):
                exit_time = 0
            dtb = self.parser.read_u64(offset + p.eproc_dtb)
            if dtb != 0 and (not dtb & 4095 == 0):
                dtb = 0
            peb_virtual = self.parser.read_u64(offset + p.eproc_peb)
            if peb_virtual != 0 and (not self._is_canonical(peb_virtual)):
                peb_virtual = 0
            wow64_ptr = self.parser.read_u64(offset + p.eproc_wow64)
            is_wow64 = bool(wow64_ptr and 18446462598732840960 <= wow64_ptr <= 18446744073709551615)
            if pid in found:
                existing = found[pid]
                if existing.peb_virtual == 0 and peb_virtual != 0:
                    found[pid] = EProcessInfo(offset=offset, pid=pid, ppid=ppid, name=name, create_time=create_time, exit_time=exit_time, directory_table_base=dtb, peb_virtual=peb_virtual, thread_count=0, handle_count=0, is_wow64=is_wow64, active=True)
                continue
            found[pid] = EProcessInfo(offset=offset, pid=pid, ppid=ppid, name=name, create_time=create_time, exit_time=exit_time, directory_table_base=dtb, peb_virtual=peb_virtual, thread_count=0, handle_count=0, is_wow64=is_wow64, active=True)
        logger.info(f'EPROCESS scan: found {len(found)} processes (after {candidates_tried} candidates)')
        return sorted(found.values(), key=lambda e: e.pid)

    def get_process_modules(self, process: EProcessInfo) -> list[ModuleInfo]:
        vat = self.get_vat()
        if vat is None or process.peb_virtual == 0:
            return []
        ppeb_params_va = vat.read_u64_virt(process.peb_virtual + self.profile.peb_process_params)
        if ppeb_params_va == 0:
            return []
        pldr_va = vat.read_u64_virt(process.peb_virtual + self.profile.peb_ldr)
        if pldr_va == 0:
            return []
        list_head_flink = vat.read_u64_virt(pldr_va + self.profile.ldr_in_load_order)
        if list_head_flink == 0:
            return []
        modules: list[ModuleInfo] = []
        seen: set[int] = set()
        current = list_head_flink
        max_iter = 1024
        for _ in range(max_iter):
            if current == 0 or current == pldr_va + self.profile.ldr_in_load_order:
                break
            if current in seen:
                break
            seen.add(current)
            entry_base = current
            dll_base = vat.read_u64_virt(entry_base + self.profile.ldr_entry_dll_base)
            size_image = vat.read_u32_virt(entry_base + self.profile.ldr_entry_size)
            full_len = vat.read_u16_virt(entry_base + self.profile.ldr_entry_full_name)
            full_buf = vat.read_u64_virt(entry_base + self.profile.ldr_entry_full_name + 8)
            full_path = ''
            if full_len > 0 and full_len < 1024 and (full_buf != 0):
                full_path = vat.read_wstring_virt(full_buf, full_len // 2)
            base_len = vat.read_u16_virt(entry_base + self.profile.ldr_entry_base_name)
            base_buf = vat.read_u64_virt(entry_base + self.profile.ldr_entry_base_name + 8)
            base_name = ''
            if base_len > 0 and base_len < 512 and (base_buf != 0):
                base_name = vat.read_wstring_virt(base_buf, base_len // 2)
            if not base_name:
                base_name = full_path.split('\\')[-1] if full_path else ''
            modules.append(ModuleInfo(base=dll_base, size=size_image, name=base_name, full_path=full_path, offset=entry_base))
            next_flink = vat.read_u64_virt(current)
            if next_flink == list_head_flink:
                break
            current = next_flink
        return modules

    def get_process_image_path(self, process: EProcessInfo) -> tuple[str, str]:
        vat = self.get_vat()
        if vat is None or process.peb_virtual == 0:
            return ('', '')
        pparams_va = vat.read_u64_virt(process.peb_virtual + self.profile.peb_process_params)
        if pparams_va == 0:
            return ('', '')
        ip_len = vat.read_u16_virt(pparams_va + self.profile.pp_image_path)
        ip_buf = vat.read_u64_virt(pparams_va + self.profile.pp_image_path + 8)
        image_path = ''
        if ip_len > 0 and ip_buf != 0:
            image_path = vat.read_wstring_virt(ip_buf, ip_len // 2)
        cl_len = vat.read_u16_virt(pparams_va + self.profile.pp_command_line)
        cl_buf = vat.read_u64_virt(pparams_va + self.profile.pp_command_line + 8)
        command_line = ''
        if cl_len > 0 and cl_buf != 0:
            command_line = vat.read_wstring_virt(cl_buf, cl_len // 2)
        return (image_path, command_line)

    def detect_version(self) -> dict:
        kusd = self.detect_kusd()
        result: dict = {'is_windows': False, 'windows_version': '', 'build_number': 0, 'arch': 'x64', 'kusd_found': False, 'dtb_found': False, 'process_count': 0}
        if kusd:
            result.update({'is_windows': True, 'windows_version': kusd.windows_version, 'build_number': kusd.build_number, 'kusd_found': True, 'system_root': kusd.system_root, 'nt_major': kusd.nt_major, 'nt_minor': kusd.nt_minor, 'product_type': kusd.product_type})
        dtb = self.find_dtb()
        result['dtb_found'] = dtb != 0
        result['dtb'] = hex(dtb) if dtb else ''
        procs = self.find_eprocess_list()
        result['process_count'] = len(procs)
        known_found = sum((1 for p in procs if p.name in KNOWN_PROCESS_NAMES))
        if known_found > 0:
            result['is_windows'] = True
            result['known_processes_found'] = known_found
        return result
__all__ = ['WindowsPluginRunner', 'KNOWN_PROCESS_NAMES', 'PROC_NAME_RE']
