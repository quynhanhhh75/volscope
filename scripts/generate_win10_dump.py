from __future__ import annotations
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
KUSD_OFFSETS = {'NtMajorVersion': 620, 'NtMinorVersion': 624, 'NtSystemRoot': 48, 'ProductType': 612, 'SuiteMask': 616, 'BuildNumber': 608, 'Architecture': 620, 'MajorVersion': 548, 'MinorVersion': 552, 'CmNtCSDVersion': 616, 'Cookie': 816}
EPOCH_WIN_TO_UNIX = 116444736000000000

def to_filetime(unix_seconds: float) -> int:
    return int(unix_seconds * 10000000.0 + EPOCH_WIN_TO_UNIX)

@dataclass
class FakeProcess:
    pid: int
    ppid: int
    name: str
    create_time_unix: float = 0.0
    exit_time_unix: float = 0.0
    peb_virtual: int = 0
    dtb: int = 0
    is_wow64: bool = False

    def name_bytes(self) -> bytes:
        b = self.name.encode('ascii', errors='replace')[:14]
        return b + b'\x00' * (15 - len(b))

@dataclass
class FakeModule:
    base: int
    size: int
    name: str
    full_path: str

class WindowsMemoryGenerator:
    KUSD_PHYS_OFFSET = 262144
    DUMP_SIZE = 256 * 1024 * 1024
    OFF_EPROC_PID = 1080
    OFF_EPROC_LINKS = 1096
    OFF_EPROC_CREATE = 1168
    OFF_EPROC_EXIT = 1176
    OFF_EPROC_PEB = 1360
    OFF_EPROC_PPID = 1344
    OFF_EPROC_DTB = 40
    OFF_EPROC_IMG = 1448
    OFF_EPROC_WOW64 = 1480
    OFF_PEB_PARAMS = 32
    OFF_PEB_LDR = 24
    OFF_PP_IMG_PATH = 96
    OFF_PP_CMD_LINE = 112
    UNICODE_STRING_SIZE = 16
    OFF_LDR_IN_LOAD = 16
    OFF_LDR_DLL_BASE = 48
    OFF_LDR_SIZE = 64
    OFF_LDR_FULL_NAME = 72
    OFF_LDR_BASE_NAME = 88

    def __init__(self):
        self.data = bytearray(self.DUMP_SIZE)
        self._next_offset = 16777216
        self._peb_offset = 33554432
        self._strings_offset = 83886080
        self.processes: list[FakeProcess] = []
        self._init_processes()

    def _init_processes(self) -> None:
        now = time.time()
        boot_time = now - 86400
        procs = [FakeProcess(pid=4, ppid=0, name='System', create_time_unix=boot_time), FakeProcess(pid=0, ppid=0, name='Idle', create_time_unix=boot_time), FakeProcess(pid=104, ppid=4, name='Registry', create_time_unix=boot_time + 1), FakeProcess(pid=296, ppid=4, name='smss.exe', create_time_unix=boot_time + 2), FakeProcess(pid=380, ppid=296, name='csrss.exe', create_time_unix=boot_time + 3), FakeProcess(pid=504, ppid=296, name='wininit.exe', create_time_unix=boot_time + 3), FakeProcess(pid=568, ppid=296, name='csrss.exe', create_time_unix=boot_time + 3), FakeProcess(pid=628, ppid=504, name='winlogon.exe', create_time_unix=boot_time + 4), FakeProcess(pid=720, ppid=504, name='services.exe', create_time_unix=boot_time + 4), FakeProcess(pid=740, ppid=504, name='lsass.exe', create_time_unix=boot_time + 4), FakeProcess(pid=832, ppid=720, name='svchost.exe', create_time_unix=boot_time + 5), FakeProcess(pid=920, ppid=720, name='svchost.exe', create_time_unix=boot_time + 5), FakeProcess(pid=1024, ppid=720, name='svchost.exe', create_time_unix=boot_time + 6), FakeProcess(pid=1156, ppid=720, name='svchost.exe', create_time_unix=boot_time + 6), FakeProcess(pid=1360, ppid=720, name='svchost.exe', create_time_unix=boot_time + 6), FakeProcess(pid=1504, ppid=568, name='dwm.exe', create_time_unix=boot_time + 8), FakeProcess(pid=1640, ppid=1360, name='taskhostw.exe', create_time_unix=boot_time + 10), FakeProcess(pid=1820, ppid=1360, name='explorer.exe', create_time_unix=boot_time + 15), FakeProcess(pid=1932, ppid=1820, name='sihost.exe', create_time_unix=boot_time + 16), FakeProcess(pid=2024, ppid=1360, name='RuntimeBroker.', create_time_unix=boot_time + 16), FakeProcess(pid=2156, ppid=1360, name='SearchIndexer.', create_time_unix=boot_time + 17), FakeProcess(pid=2280, ppid=2156, name='SearchProtocol', create_time_unix=boot_time + 17), FakeProcess(pid=2340, ppid=2156, name='SearchFilter.', create_time_unix=boot_time + 17), FakeProcess(pid=2500, ppid=920, name='MsMpEng.exe', create_time_unix=boot_time + 18), FakeProcess(pid=2620, ppid=1820, name='cmd.exe', create_time_unix=now - 300), FakeProcess(pid=2740, ppid=2620, name='powershell.exe', create_time_unix=now - 120), FakeProcess(pid=2900, ppid=2740, name='malware.exe', create_time_unix=now - 60, exit_time_unix=now - 59)]
        self.processes = procs

    def _alloc_eprocess_pool(self) -> int:
        off = self._next_offset
        self._next_offset += 4096
        if self._next_offset > 33554432:
            raise RuntimeError('EPROCESS pool exhausted')
        return off

    def _alloc_peb_pool(self) -> int:
        off = self._peb_offset
        self._peb_offset += 4096
        if self._peb_offset > 50331648:
            raise RuntimeError('PEB pool exhausted')
        return off

    def _alloc_strings(self, length: int) -> int:
        off = self._strings_offset
        self._strings_offset += max(256, length + 255 & ~255)
        if self._strings_offset > self.DUMP_SIZE - 4096:
            raise RuntimeError('String pool exhausted')
        return off

    def _alloc_page_table(self) -> int:
        raise NotImplementedError

    def _write(self, offset: int, data: bytes) -> None:
        if offset + len(data) > len(self.data):
            raise RuntimeError(f'Out of bounds: {hex(offset)} + {len(data)}')
        self.data[offset:offset + len(data)] = data

    def _write_u32(self, offset: int, val: int) -> None:
        self._write(offset, struct.pack('<I', val & 4294967295))

    def _write_u16(self, offset: int, val: int) -> None:
        self._write(offset, struct.pack('<H', val & 65535))

    def _write_u64(self, offset: int, val: int) -> None:
        self._write(offset, struct.pack('<Q', val & 18446744073709551615))

    def _write_wstring(self, offset: int, s: str) -> None:
        encoded = s.encode('utf-16-le') + b'\x00\x00'
        self._write(offset, encoded)
        return len(encoded) - 2

    def build(self) -> bytes:
        print('[*] Building Windows 10 19041 x64 synthetic memory dump...')
        print(f'    Total size: {self.DUMP_SIZE / 1024 / 1024:.0f} MB')
        self._setup_kusd()
        print(f'    [+] KUSER_SHARED_DATA at {self.KUSD_PHYS_OFFSET:#x}')
        self._setup_kernel_dtb()
        print('    [+] Kernel DTB at 0x1000, KUSD virtual->physical mapped')
        self._setup_eprocess_list()
        print(f'    [+] Created {len(self.processes)} EPROCESS structures')
        for proc in self.processes:
            if proc.pid == 0:
                continue
            self._setup_peb_and_modules(proc)
        print(f'    [+] Created PEB + modules for processes')
        self._setup_injection_markers()
        print('    [+] Added injection test markers')
        self._setup_network_pool()
        print('    [+] Added network connection pool')
        return bytes(self.data)

    def _setup_kusd(self) -> None:
        offset = self.KUSD_PHYS_OFFSET
        self._write_wstring(offset + 48, 'C:\\Windows')
        self._write_u32(offset + KUSD_OFFSETS['NtMajorVersion'], 10)
        self._write_u32(offset + KUSD_OFFSETS['NtMinorVersion'], 0)
        self._write_u32(offset + KUSD_OFFSETS['BuildNumber'], 19041)
        self._write_u32(offset + KUSD_OFFSETS['MajorVersion'], 15)
        self._write_u32(offset + KUSD_OFFSETS['MinorVersion'], 0)
        self._write_u32(offset + KUSD_OFFSETS['ProductType'], 1)
        self._write_u32(offset + KUSD_OFFSETS['SuiteMask'], 272)
        self._write_u32(offset + 816, 3141592654)

    def _setup_kernel_dtb(self) -> None:
        pml4_phys = 4096
        pdpt_phys = 8192
        pml4e = pdpt_phys | 7
        self._write_u64(pml4_phys + 495 * 8, pml4e)
        pdt_phys = 12288
        pdpte = pdt_phys | 7
        self._write_u64(pdpt_phys + 0 * 8, pdpte)
        pt_phys = 16384
        pde = pt_phys | 7
        self._write_u64(pdt_phys + 0 * 8, pde)
        kusd_phys = self.KUSD_PHYS_OFFSET
        pte = kusd_phys | 7
        self._write_u64(pt_phys + 0 * 8, pte)
        for i in range(1, 16):
            kusd_page = kusd_phys + i * 4096
            if kusd_page >= self.DUMP_SIZE:
                continue
            self._write_u64(pt_phys + i * 8, kusd_page | 7)

    def _setup_eprocess_list(self) -> None:
        eproc_offsets: list[tuple[FakeProcess, int]] = []
        for proc in self.processes:
            offset = self._alloc_eprocess_pool()
            eproc_offsets.append((proc, offset))
        for proc, offset in eproc_offsets:
            pass
        links = []
        for i, (proc, offset) in enumerate(eproc_offsets):
            virt = 18446735277616529408 + offset
            links.append(virt)
        n = len(eproc_offsets)
        for i, (proc, offset) in enumerate(eproc_offsets):
            flink_virt = links[(i + 1) % n]
            blink_virt = links[(i - 1) % n]
            self._write_u64(offset + self.OFF_EPROC_LINKS, flink_virt)
            self._write_u64(offset + self.OFF_EPROC_LINKS + 8, blink_virt)
        for proc, offset in eproc_offsets:
            self._write_u32(offset + self.OFF_EPROC_PID, proc.pid)
            self._write_u32(offset + self.OFF_EPROC_PPID, proc.ppid)
            self._write(offset + self.OFF_EPROC_IMG, proc.name_bytes())
            if proc.create_time_unix:
                self._write_u64(offset + self.OFF_EPROC_CREATE, to_filetime(proc.create_time_unix))
            else:
                self._write_u64(offset + self.OFF_EPROC_CREATE, 0)
            if proc.exit_time_unix:
                self._write_u64(offset + self.OFF_EPROC_EXIT, to_filetime(proc.exit_time_unix))
            else:
                self._write_u64(offset + self.OFF_EPROC_EXIT, 0)
            peb_virt = 0
            if proc.pid != 0:
                peb_phys = self._alloc_peb_pool()
                peb_virt = peb_phys
                proc.peb_virtual = peb_virt
                proc.dtb = peb_phys
            self._write_u64(offset + self.OFF_EPROC_PEB, peb_virt)
            self._write_u64(offset + self.OFF_EPROC_DTB, 0)
            self._write_u64(offset + self.OFF_EPROC_WOW64, 0)
        pdpt_phys = 20480
        pml4e0 = pdpt_phys | 7
        self._write_u64(4096 + 0 * 8, pml4e0)
        pdt_phys = 24576
        pdpte0 = pdt_phys | 7
        self._write_u64(pdpt_phys + 0 * 8, pdpte0)
        for pd_idx in range(8, 48):
            phys = pd_idx << 21
            if phys >= self.DUMP_SIZE:
                break
            pde = phys | 135
            self._write_u64(pdt_phys + pd_idx * 8, pde)

    def _setup_peb_and_modules(self, proc: FakeProcess) -> None:
        if proc.pid == 0 or proc.peb_virtual == 0:
            return
        peb_phys = proc.dtb
        pp_phys = self._alloc_strings(512)
        image_path = f'C:\\Windows\\System32\\{proc.name}'
        cmd_line = f'"{image_path}"'
        ip_buf_phys = self._alloc_strings(len(image_path) * 2 + 4)
        ip_len_bytes = self._write_wstring(ip_buf_phys, image_path)
        cl_buf_phys = self._alloc_strings(len(cmd_line) * 2 + 4)
        cl_len_bytes = self._write_wstring(cl_buf_phys, cmd_line)
        self._write(pp_phys + self.OFF_PP_IMG_PATH, struct.pack('<HHI', ip_len_bytes, ip_len_bytes + 2, 0)[:8])
        self._write_u64(pp_phys + self.OFF_PP_IMG_PATH + 8, ip_buf_phys)
        self._write(pp_phys + self.OFF_PP_CMD_LINE, struct.pack('<HHI', cl_len_bytes, cl_len_bytes + 2, 0)[:8])
        self._write_u64(pp_phys + self.OFF_PP_CMD_LINE + 8, cl_buf_phys)
        pp_virt = pp_phys
        self._write_u64(peb_phys + self.OFF_PEB_PARAMS, pp_virt)
        ldr_phys = self._alloc_strings(4096)
        ldr_virt = ldr_phys
        self._write_u64(peb_phys + self.OFF_PEB_LDR, ldr_virt)
        modules: list[FakeModule] = [FakeModule(549604818944, 2064384, 'ntdll.dll', f'C:\\Windows\\System32\\ntdll.dll'), FakeModule(549604818944 + 2097152, 1310720, 'kernel32.dll', f'C:\\Windows\\System32\\kernel32.dll'), FakeModule(549604818944 + 4194304, 1572864, 'kernelbase.dll', f'C:\\Windows\\System32\\kernelbase.dll'), FakeModule(549604818944 + 6291456, 917504, 'ucrtbase.dll', f'C:\\Windows\\System32\\ucrtbase.dll'), FakeModule(549604818944 + 8388608, 786432, proc.name.lower(), f'C:\\Windows\\System32\\{proc.name.lower()}')]
        ldr_entry_phys_list: list[int] = []
        for mod in modules:
            entry_phys = self._alloc_strings(512)
            ldr_entry_phys_list.append(entry_phys)
            self._write_u64(entry_phys + self.OFF_LDR_DLL_BASE, mod.base)
            self._write_u32(entry_phys + self.OFF_LDR_SIZE, mod.size)
            full_buf_phys = self._alloc_strings(len(mod.full_path) * 2 + 4)
            full_len = self._write_wstring(full_buf_phys, mod.full_path)
            self._write(entry_phys + self.OFF_LDR_FULL_NAME, struct.pack('<HHI', full_len, full_len + 2, 0)[:8])
            self._write_u64(entry_phys + self.OFF_LDR_FULL_NAME + 8, full_buf_phys)
            base_buf_phys = self._alloc_strings(len(mod.name) * 2 + 4)
            base_len = self._write_wstring(base_buf_phys, mod.name)
            self._write(entry_phys + self.OFF_LDR_BASE_NAME, struct.pack('<HHI', base_len, base_len + 2, 0)[:8])
            self._write_u64(entry_phys + self.OFF_LDR_BASE_NAME + 8, base_buf_phys)
        n_mods = len(ldr_entry_phys_list)
        head_flink_virt = ldr_entry_phys_list[0]
        head_blink_virt = ldr_entry_phys_list[-1]
        self._write_u64(ldr_phys + self.OFF_LDR_IN_LOAD, head_flink_virt)
        self._write_u64(ldr_phys + self.OFF_LDR_IN_LOAD + 8, head_blink_virt)
        for i, entry_phys in enumerate(ldr_entry_phys_list):
            next_flink = ldr_entry_phys_list[(i + 1) % n_mods]
            prev_blink = ldr_entry_phys_list[(i - 1) % n_mods]
            if i == n_mods - 1:
                next_flink = ldr_phys + self.OFF_LDR_IN_LOAD
            self._write_u64(entry_phys, next_flink)
            self._write_u64(entry_phys + 8, prev_blink)

    def _setup_injection_markers(self) -> None:
        malware_proc = None
        for proc in self.processes:
            if proc.name == 'malware.exe':
                malware_proc = proc
                break
        if not malware_proc:
            return
        malware_eproc_offset = None
        for offset in range(16777216, 33554432, 4096):
            name_bytes = self.data[offset + self.OFF_EPROC_IMG:offset + self.OFF_EPROC_IMG + 15]
            nul = name_bytes.find(b'\x00')
            if nul > 0:
                name = name_bytes[:nul].decode('ascii', errors='replace')
                if name == 'malware.exe':
                    malware_eproc_offset = offset
                    break
        if not malware_eproc_offset:
            return
        vad_root_phys = 100663296
        if vad_root_phys + 65536 > self.DUMP_SIZE:
            return
        shellcode = b'H\xb8' + b'AAAAAAAA' + b'\xff\xe0'
        shellcode_page = shellcode + b'\xcc' * (4096 - len(shellcode))
        self._write(vad_root_phys, shellcode_page)
        injection_map_phys = 101711872
        if injection_map_phys + 256 > self.DUMP_SIZE:
            return
        self._write_u64(injection_map_phys, 549604818944 + 10485760)
        self._write_u32(injection_map_phys + 8, 4096)
        self._write_u32(injection_map_phys + 12, 64)

    def _setup_network_pool(self) -> None:
        net_pool_phys = 117440512
        if net_pool_phys + 4096 > self.DUMP_SIZE:
            return
        POOL_TAG_TCP = 1164993364
        POOL_TAG_UDP = 1164993365
        connections = [('192.168.1.10', 50000, '10.0.0.1', 80, 'ESTABLISHED', 832, POOL_TAG_TCP), ('192.168.1.10', 50001, '8.8.8.8', 53, 'ESTABLISHED', 920, POOL_TAG_TCP), ('0.0.0.0', 445, '0.0.0.0', 0, 'LISTEN', 4, POOL_TAG_TCP), ('127.0.0.1', 5040, '0.0.0.0', 0, 'LISTEN', 1156, POOL_TAG_TCP), ('192.168.1.10', 50002, '185.220.101.45', 4444, 'ESTABLISHED', 2900, POOL_TAG_TCP)]
        offset = net_pool_phys
        for conn in connections:
            self._write_u32(offset, conn[6])
            self._write_u32(offset + 4, 256)
            local_ip = bytes((int(x) for x in conn[0].split('.')))
            self._write(offset + 8, local_ip)
            self._write_u16(offset + 12, conn[1])
            remote_ip = bytes((int(x) for x in conn[2].split('.')))
            self._write(offset + 14, remote_ip)
            self._write_u16(offset + 18, conn[3])
            state_bytes = conn[4].encode('ascii') + b'\x00' * 16
            self._write(offset + 20, state_bytes[:16])
            self._write_u32(offset + 36, conn[5])
            offset += 64
if __name__ == '__main__':
    import sys
    out_path = sys.argv[1] if len(sys.argv) > 1 else '/tmp/win10_test.raw'
    gen = WindowsMemoryGenerator()
    data = gen.build()
    Path(out_path).write_bytes(data)
    print(f'\n[*] Wrote {len(data)} bytes to {out_path}')
    print(f"    MD5: {__import__('hashlib').md5(data).hexdigest()}")
