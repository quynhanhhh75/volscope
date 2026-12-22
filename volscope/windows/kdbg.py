from __future__ import annotations
import logging
import struct
from dataclasses import dataclass, field
from typing import Iterator, Optional
from volscope.parser import MemoryParser
from volscope.windows.structures import EProcessInfo, ModuleInfo
logger = logging.getLogger('volscope.windows.kdbg')
KPCR_SELF_X86 = 4292866048
KUSD_VIRTUAL_X86 = 4292804608
KERNEL_MIN_X86 = 2147483648
KERNEL_MAX_X86 = 2415919104
KERNEL_MIN_X64 = 18446603336221196288
KERNEL_MAX_X64 = 18446744073708503040
X86_LINKS_CANDIDATES = (136, 136, 152)
X86_PID_CANDIDATES = (132, 148)
X86_NAME_CANDIDATES = (356, 372, 348, 360, 368, 508, 476)
X86_PPID_CANDIDATES = (332, 292, 296, 328)
X86_PEB_CANDIDATES = (432, 16, 24, 68, 396)
X86_VAD_ROOT_CANDIDATES = (284, 400, 296, 300, 396, 304)
X64_PROFILE_CANDIDATES = {19041: {'links': 1096, 'pid': 1080, 'name': 1448, 'ppid': 1344, 'peb': 1360, 'dtb': 40, 'vad': 2008, 'create': 1168, 'exit': 1176}, 18362: {'links': 1096, 'pid': 1080, 'name': 1448, 'ppid': 1344, 'peb': 1360, 'dtb': 40, 'vad': 2008, 'create': 1168, 'exit': 1176}, 17763: {'links': 1096, 'pid': 1080, 'name': 1400, 'ppid': 1312, 'peb': 1360, 'dtb': 40, 'vad': 1992, 'create': 1168, 'exit': 1176}, 14393: {'links': 984, 'pid': 968, 'name': 1272, 'ppid': 1088, 'peb': 1136, 'dtb': 40, 'vad': 748, 'create': 1016, 'exit': 1024}, 7601: {'links': 392, 'pid': 384, 'name': 736, 'ppid': 596, 'peb': 824, 'dtb': 40, 'vad': 1096, 'create': 496, 'exit': 504}, 7600: {'links': 392, 'pid': 384, 'name': 736, 'ppid': 596, 'peb': 824, 'dtb': 40, 'vad': 1096, 'create': 496, 'exit': 504}}
KNOWN_NAMES = (b'System', b'smss.exe', b'csrss.exe', b'winlogon.exe', b'services.exe', b'lsass.exe', b'explorer.exe')

def _is_kernel_ptr_x86(va: int) -> bool:
    return KERNEL_MIN_X86 <= va < KERNEL_MAX_X86

def _is_kernel_ptr_x64(va: int) -> bool:
    return KERNEL_MIN_X64 <= va < KERNEL_MAX_X64

@dataclass
class KdbgContext:
    arch: str
    kpcr_physical: int = 0
    version_block_va: int = 0
    kdbg_va: int = 0
    kern_base: int = 0
    build_number: int = 0
    machine_type: int = 0
    ps_loaded_module_list_va: int = 0
    ps_active_process_head_va: int = 0
    active_process_head_physical: int = 0
    loaded_module_list_physical: int = 0
    encoded: bool = False
    ki_wait_never: int = 0
    ki_wait_always: int = 0
    extout: dict = field(default_factory=dict)

    def summary(self) -> dict:
        return {'arch': self.arch, 'kpcr_physical': hex(self.kpcr_physical), 'version_block_va': hex(self.version_block_va), 'kdbg_va': hex(self.kdbg_va), 'kern_base': hex(self.kern_base), 'build_number': self.build_number, 'machine_type': hex(self.machine_type) if self.machine_type else '', 'ps_loaded_module_list_va': hex(self.ps_loaded_module_list_va) if self.ps_loaded_module_list_va else '', 'ps_active_process_head_va': hex(self.ps_active_process_head_va) if self.ps_active_process_head_va else '', 'encoded_kdbg': self.encoded}

@dataclass
class LayoutProfile:
    arch: str
    links: int
    pid: int
    name: int
    ppid: int
    peb: int
    dtb: int
    vad_root: int
    create_time: int = 0
    exit_time: int = 0
    pointer_size: int = 4

    def to_dict(self) -> dict:
        return {k: hex(v) if isinstance(v, int) and k not in ('pointer_size',) else v for k, v in self.__dict__.items()}

def ror64(value: int, count: int) -> int:
    count &= 63
    return (value >> count | value << 64 - count) & 18446744073709551615

def decode_pointer(encoded: int, ki_wait_never: int, ki_wait_always: int) -> int:
    value = ror64(encoded ^ ki_wait_never, ki_wait_never & 255)
    return value ^ ki_wait_always

class KdbgWin8PlusLocator:
    """Windows 8/10/11 x64 KDBG locator with KiWaitNever/Always decoding.

    Falls back to plaintext KDBG blocks (Win7 and synthetic dumps) when the
    masks are zero.
    """

    def __init__(self, parser: MemoryParser):
        self.parser = parser
        from volscope.windows.kdbg_decrypt import KdbgDecoder
        self.decoder = KdbgDecoder(parser)

    def locate(self) -> Optional[KdbgContext]:
        try:
            from volscope.windows.kdbg_decrypt import is_kernel_ptr64
        except ImportError:
            is_kernel_ptr64 = _is_kernel_ptr_x64
        reports = self.decoder.decode_all_blocks()
        for rep in reports:
            for name in ('PsActiveProcessHead', 'PsLoadedModuleList'):
                head = rep.pointers.get(name)
                if head is None or not is_kernel_ptr64(head):
                    continue
                for build, offsets in X64_PROFILE_CANDIDATES.items():
                    if self._validate_proc_head_x64(head, offsets):
                        ctx = KdbgContext(arch='x64', kdbg_va=rep.kdbg_phys, build_number=build, ps_active_process_head_va=head)
                        ctx.encoded = rep.source == 'encoded'
                        ctx.ki_wait_never = rep.ki_wait_never
                        ctx.ki_wait_always = rep.ki_wait_always
                        ctx.active_process_head_physical = rep.kdbg_phys + 0x10
                        lm = rep.pointers.get('PsLoadedModuleList')
                        if lm and is_kernel_ptr64(lm):
                            ctx.ps_loaded_module_list_va = lm
                            ctx.loaded_module_list_physical = rep.kdbg_phys + 0x18
                        logger.info(f'KDBG x64 (Win8+) at {rep.kdbg_phys:#x} build={build} head={head:#x} encoded={ctx.encoded}')
                        return ctx
        return None

    def _validate_proc_head_x64(self, head_va: int, offsets: dict) -> bool:
        hp = self._resolve_phys_x64(head_va)
        if hp < 0:
            return False
        flink = self.parser.read_u64(hp)
        if not _is_kernel_ptr_x64(flink):
            return False
        eproc_va = flink - offsets['links']
        ep = self._resolve_phys_x64(eproc_va)
        if ep < 0:
            return False
        raw = self.parser.read(ep + offsets['name'], 8)
        return any((raw.startswith(k) for k in KNOWN_NAMES))

    def _resolve_phys_x64(self, va: int) -> int:
        max_phys = getattr(self.parser.info, 'max_physical', 0) or self.parser.info.size
        for delta in (18446735277616529408, 18446603336221196288, 18446612132314218496):
            pa = va - delta
            if 0 <= pa < max_phys:
                return pa
        return -1

class KdbgEngine:

    def __init__(self, parser: MemoryParser):
        self.parser = parser
        self._ctx: Optional[KdbgContext] = None
        self._layout: Optional[LayoutProfile] = None

    def locate(self) -> Optional[KdbgContext]:
        if self._ctx is not None:
            return self._ctx
        try:
            from volscope.windows.kdbg_decrypt import KdbgDecoder
            reports = KdbgDecoder(self.parser).decode_all_blocks()
        except Exception as e:
            logger.debug(f'Win8+ KDBG decode unavailable: {e}')
            reports = []
        for rep in reports:
            heads = list(rep.pointers.values()) + rep.plaintext_candidates if rep.source == 'encoded' else rep.plaintext_candidates
            for head in heads:
                if not head:
                    continue
                for build, offsets in X64_PROFILE_CANDIDATES.items():
                    if self._validate_proc_head_x64(head, offsets):
                        ctx = KdbgContext(arch='x64', kdbg_va=rep.kdbg_phys, build_number=build, ps_active_process_head_va=head)
                        ctx.encoded = rep.source == 'encoded'
                        ctx.ki_wait_never = rep.ki_wait_never
                        ctx.ki_wait_always = rep.ki_wait_always
                        ctx.active_process_head_physical = rep.kdbg_phys + 0x10
                        lm = rep.pointers.get('PsLoadedModuleList')
                        if lm and _is_kernel_ptr_x64(lm):
                            ctx.ps_loaded_module_list_va = lm
                            ctx.loaded_module_list_physical = rep.kdbg_phys + 0x18
                        logger.info(f'KDBG x64 Win8+ decode: build={build} head={head:#x} encoded={ctx.encoded}')
                        self._ctx = ctx
                        return ctx
        ctx = self._locate_x86()
        if ctx is None:
            ctx = self._locate_x64()
        self._ctx = ctx
        return ctx

    def _find_kpcr_x86(self) -> int:
        needle = struct.pack('<I', KPCR_SELF_X86)
        pos = 0
        max_scan = min(self.parser.info.size, 1 << 32)
        while pos < max_scan:
            idx = -1
            for hit in self.parser.scan(needle, start=pos, end=min(max_scan, pos + 64 * 1024 * 1024)):
                idx = hit
                break
            if idx < 0:
                break
            cand = idx - 28
            if cand >= 4096:
                idt = self.parser.read_u32(cand + 56)
                gdt = self.parser.read_u32(cand + 60)
                kvb = self.parser.read_u32(cand + 52)
                if idt and gdt and _is_kernel_ptr_x86(idt) and _is_kernel_ptr_x86(gdt) and _is_kernel_ptr_x86(kvb):
                    logger.info(f'KPCR x86 at physical {cand:#x} (IDT={idt:#x} GDT={gdt:#x} KdVersionBlock={kvb:#x})')
                    return cand
            pos = idx + 1
        return 0

    def _locate_x86(self) -> Optional[KdbgContext]:
        kpcr_pa = self._find_kpcr_x86()
        if not kpcr_pa:
            return None
        kvb = self.parser.read_u32(kpcr_pa + 52)
        if not _is_kernel_ptr_x86(kvb):
            return None
        kvb_pa = kvb - KERNEL_MIN_X86
        if kvb_pa + 64 >= self.parser.info.size:
            return None
        ctx = KdbgContext(arch='x86', kpcr_physical=kpcr_pa, version_block_va=kvb)
        major_minor = self.parser.read_u32(kvb_pa)
        ctx.build_number = major_minor >> 16 & 65535
        ctx.machine_type = self.parser.read_u16(kvb_pa + 8)
        ctx.kern_base = self.parser.read_u32(kvb_pa + 16)
        ctx.ps_loaded_module_list_va = self.parser.read_u32(kvb_pa + 24)
        logger.info(f'KdVersionBlock: build={ctx.build_number} machine={ctx.machine_type:#x} kern_base={ctx.kern_base:#x} PsLoadedModuleList={ctx.ps_loaded_module_list_va:#x}')
        for off in range(0, 256, 4):
            v = self.parser.read_u32(kvb_pa + off)
            if v != 1195525195:
                continue
            magic_va = kvb + off
            ctx.kdbg_va = magic_va
            break
        if not ctx.kdbg_va:
            for off in range(0, 128):
                if self.parser.read_u32(kvb_pa + off) == 1195525195:
                    ctx.kdbg_va = kvb + off
                    break
        kdbg_pa = ctx.kdbg_va - KERNEL_MIN_X86 if ctx.kdbg_va else 0
        ctx.loaded_module_list_physical = self._resolve_phys(ctx.ps_loaded_module_list_va, 4) if ctx.ps_loaded_module_list_va else 0
        head = self._scan_head_x86(kdbg_pa)
        ctx.ps_active_process_head_va = head
        ctx.active_process_head_physical = self._resolve_phys(head, 4) if head else 0
        self._ctx = ctx
        return ctx

    def _resolve_phys(self, va: int, ptr_size: int) -> int:
        if ptr_size == 4:
            pa = (va & 4294967295) - KERNEL_MIN_X86
        else:
            pa = None
        if pa is not None and 4096 <= pa < self.parser.info.size:
            return pa
        return 0

    def _scan_head_x86(self, kdbg_pa: int) -> int:
        candidates = []
        if kdbg_pa:
            for off in (64, 56, 72, 80, 88, 8, 16):
                candidates.append(self.parser.read_u32(kdbg_pa + off))
        for cand in candidates:
            if self._validate_proc_head_x86(cand):
                logger.info(f'PsActiveProcessHead validated at {cand:#x}')
                return cand
        if kdbg_pa:
            for off in range(8, 656, 4):
                cand = self.parser.read_u32(kdbg_pa + off)
                if _is_kernel_ptr_x86(cand) and self._validate_proc_head_x86(cand):
                    logger.info(f'PsActiveProcessHead found at KDBG+{off:#x} = {cand:#x}')
                    return cand
        return 0

    def _validate_proc_head_x86(self, head_va: int) -> bool:
        if not _is_kernel_ptr_x86(head_va):
            return False
        hp = head_va - KERNEL_MIN_X86
        if hp + 8 > self.parser.info.size:
            return False
        flink = self.parser.read_u32(hp)
        if not _is_kernel_ptr_x86(flink) or flink == head_va:
            return False
        for links in X86_LINKS_CANDIDATES:
            eproc_va = flink - links & 4294967295
            ep = eproc_va - KERNEL_MIN_X86
            if ep < 4096 or ep + 416 > self.parser.info.size:
                continue
            pid = self.parser.read_u32(ep + 132)
            if pid > 65535:
                continue
            name_hit = self._name_hit(ep)
            if name_hit is not None:
                return True
        return False

    def _name_hit(self, ep: int) -> Optional[int]:
        for noff in X86_NAME_CANDIDATES:
            raw = self.parser.read(ep + noff, 8)
            for known in KNOWN_NAMES:
                if raw.startswith(known):
                    return noff
        return None

    def _locate_x64(self) -> Optional[KdbgContext]:
        hits = []
        try:
            mm = self.parser._mmap
        except Exception:
            mm = None
        if mm is None:
            return None
        pos = 0
        while len(hits) < 8:
            try:
                idx = mm.find(b'KDBG', pos)
            except (ValueError, TypeError):
                break
            if idx < 0:
                break
            hits.append(idx)
            pos = idx + 1
        for h in hits:
            if h + 656 > self.parser.info.size:
                continue
            for off in (8, 16, 24):
                head = self.parser.read_u64(h + off)
                if not _is_kernel_ptr_x64(head):
                    continue
                for build, offsets in X64_PROFILE_CANDIDATES.items():
                    if self._validate_proc_head_x64(head, offsets):
                        ctx = KdbgContext(arch='x64', kdbg_va=h, build_number=build, ps_active_process_head_va=head)
                        ctx.active_process_head_physical = h + off
                        lm = self.parser.read_u64(h + off + 8)
                        if _is_kernel_ptr_x64(lm):
                            ctx.ps_loaded_module_list_va = lm
                            ctx.loaded_module_list_physical = h + off + 8
                        logger.info(f'KDBG x64 at {h:#x} (build {build}) head={head:#x}')
                        return ctx
        return None

    def _validate_proc_head_x64(self, head_va: int, offsets: dict) -> bool:
        hp = self._resolve_phys_x64(head_va)
        if hp < 0:
            return False
        flink = self.parser.read_u64(hp)
        if not _is_kernel_ptr_x64(flink):
            return False
        eproc_va = flink - offsets['links']
        ep = self._resolve_phys_x64(eproc_va)
        if ep < 0:
            return False
        raw = self.parser.read(ep + offsets['name'], 8)
        return any((raw.startswith(k) for k in KNOWN_NAMES))

    def _resolve_phys_x64(self, va: int) -> int:
        max_phys = getattr(self.parser.info, 'max_physical', 0) or self.parser.info.size
        for delta in (18446735277616529408, 18446603336221196288, 18446612132314218496):
            pa = va - delta
            if 0 <= pa < max_phys:
                return pa
        return -1

    def derive_layout_x86(self) -> Optional[LayoutProfile]:
        if self._layout is not None:
            return self._layout
        ctx = self.locate()
        if ctx is None or ctx.arch != 'x86' or (not ctx.ps_active_process_head_va):
            return None
        hp = ctx.ps_active_process_head_va - KERNEL_MIN_X86
        links = 0
        pid = 0
        name = 0
        ppid = 0
        peb = 0
        first_ep = 0
        for lk in X86_LINKS_CANDIDATES:
            flink = self.parser.read_u32(hp)
            ep = flink - lk & 4294967295
            ep_pa = ep - KERNEL_MIN_X86
            if ep_pa < 4096 or ep_pa + 768 > self.parser.info.size:
                continue
            if self._name_hit(ep_pa) is None:
                continue
            links = lk
            first_ep = ep_pa
            break
        if not links:
            return None
        pid = 132 if self.parser.read_u32(first_ep + 132) <= 65535 else 148
        hits = {}
        for noff in X86_NAME_CANDIDATES:
            raw = self.parser.read(first_ep + noff, 16)
            if any((raw.startswith(k) for k in KNOWN_NAMES)):
                hits[noff] = hits.get(noff, 0) + 1
        name = max(hits, key=hits.get) if hits else 356
        cur = self.parser.read_u32(hp)
        count = 0
        pids: list[int] = []
        ppid_scores: dict[int, int] = {}
        peb_scores: dict[int, int] = {}
        seen = set()
        while cur not in seen and count < 128:
            seen.add(cur)
            cp = cur - KERNEL_MIN_X86
            if cp < 4096 or cp + 768 > self.parser.info.size:
                break
            ep = cur - links & 4294967295
            ep_pa = ep - KERNEL_MIN_X86
            if ep_pa < 4096:
                break
            pid_val = self.parser.read_u32(ep_pa + pid)
            if pid_val > 65535:
                break
            pids.append(pid_val)
            count += 1
            nxt = self.parser.read_u32(ep_pa + links)
            if nxt == ctx.ps_active_process_head_va:
                break
            cur = nxt
        pid_set = set(pids)
        ppid_scores: dict[int, float] = {}
        peb_scores: dict[int, int] = {}
        for poff in X86_PPID_CANDIDATES:
            matches = 0
            total = 0
            cur2 = self.parser.read_u32(hp)
            steps = 0
            while steps < count and steps < 128:
                steps += 1
                ep2 = cur2 - links & 4294967295
                ep2_pa = ep2 - KERNEL_MIN_X86
                if ep2_pa < 4096 or ep2_pa + 768 > self.parser.info.size:
                    break
                v = self.parser.read_u32(ep2_pa + poff)
                if v:
                    total += 1
                    if v in pid_set:
                        matches += 1
                nxt2 = self.parser.read_u32(ep2_pa + links)
                if nxt2 == ctx.ps_active_process_head_va:
                    break
                cur2 = nxt2
            ppid_scores[poff] = matches / total if total else 0.0
        ppid = max(ppid_scores, key=ppid_scores.get) if ppid_scores else 292
        for poff in X86_PEB_CANDIDATES:
            score = 0
            cur2 = self.parser.read_u32(hp)
            steps = 0
            while steps < count and steps < 128:
                steps += 1
                ep2 = cur2 - links & 4294967295
                ep2_pa = ep2 - KERNEL_MIN_X86
                if ep2_pa < 4096 or ep2_pa + 768 > self.parser.info.size:
                    break
                v = self.parser.read_u32(ep2_pa + poff)
                if 2147418111 >= v >= self.parser.info.size and v & 4095 == 0:
                    score += 1
                nxt2 = self.parser.read_u32(ep2_pa + links)
                if nxt2 == ctx.ps_active_process_head_va:
                    break
                cur2 = nxt2
            peb_scores[poff] = score
        peb = max(peb_scores, key=peb_scores.get) if peb_scores else 432
        vad = self._derive_vad_root_x86(count, seen, links, name)
        self._layout = LayoutProfile(arch='x86', links=links, pid=pid, name=name, ppid=ppid, peb=peb, dtb=24, vad_root=vad)
        logger.info(f'x86 layout auto-derive: {self._layout.to_dict()} ({count} processes validated)')
        return self._layout

    def _derive_vad_root_x86(self, count: int, seen: set, links: int, name: int) -> int:
        cur = self.parser.read_u32(self._ctx.ps_active_process_head_va - KERNEL_MIN_X86)
        scored: dict[int, int] = {}
        steps = 0
        while steps < 40:
            steps += 1
            ep = cur - links & 4294967295
            ep_pa = ep - KERNEL_MIN_X86
            if ep_pa < 4096 or ep_pa + 768 > self.parser.info.size:
                break
            nm = self.parser.read(ep_pa + name, 8)
            if nm.startswith(b'explorer.exe') or nm.startswith(b'cmd.exe') or nm.startswith(b'firefox.exe'):
                for voff in X86_VAD_ROOT_CANDIDATES + (396, 400, 404, 408, 412, 416, 388, 384, 336, 328, 320, 312, 308):
                    v = self.parser.read_u32(ep_pa + voff)
                    if not _is_kernel_ptr_x86(v):
                        continue
                    if self._walk_vad_probe(v):
                        scored[voff] = scored.get(voff, 0) + 1
            nxt = self.parser.read_u32(ep_pa + links)
            if nxt == self._ctx.ps_active_process_head_va:
                break
            cur = nxt
        if scored:
            best = max(scored, key=scored.get)
            logger.info(f'VadRoot x86 offset validated: +{best:#x} (score {scored[best]})')
            return best
        return 284

    def _walk_vad_probe(self, root_va: int) -> bool:
        stack = [root_va]
        seen = set()
        valid = 0
        layouts = ((0, 4, 8, 12), (4, 0, 12, 8))
        while stack and valid < 400:
            node = stack.pop()
            if node in seen or not _is_kernel_ptr_x86(node):
                continue
            seen.add(node)
            np = node - KERNEL_MIN_X86
            if np < 4096 or np + 64 > self.parser.info.size:
                continue
            for lo, ro, so, eo in layouts:
                s = self.parser.read_u32(np + so)
                e = self.parser.read_u32(np + eo)
                if e >= s and e < 524288:
                    valid += 1
                    stack.append(self.parser.read_u32(np + lo))
                    stack.append(self.parser.read_u32(np + ro))
                    break
        return valid >= 5

    def walk_processes(self, layout: LayoutProfile) -> list[EProcessInfo]:
        ctx = self.locate()
        if ctx is None or not ctx.ps_active_process_head_va:
            return []
        procs = []
        head_va = ctx.ps_active_process_head_va
        if ctx.arch == 'x86':
            hp = head_va - KERNEL_MIN_X86
            cur = self.parser.read_u32(hp)
            seen = set()
            while cur not in seen and len(procs) < 1024:
                seen.add(cur)
                ep = cur - layout.links & 4294967295
                ep_pa = ep - KERNEL_MIN_X86
                if ep_pa < 4096 or ep_pa + 768 > self.parser.info.size:
                    break
                info = self._read_eprocess_x86(ep, ep_pa, layout)
                if info is None:
                    break
                procs.append(info)
                nxt = self.parser.read_u32(ep_pa + layout.links)
                if nxt == head_va:
                    break
                cur = nxt
        return procs

    def _read_eprocess_x86(self, ep: int, ep_pa: int, layout: LayoutProfile) -> Optional[EProcessInfo]:
        pid = self.parser.read_u32(ep_pa + layout.pid)
        if pid > 65535:
            return None
        name_raw = self.parser.read(ep_pa + layout.name, 16)
        nul = name_raw.find(b'\x00')
        if nul == 0:
            name = ''
        else:
            name = name_raw[:nul if nul > 0 else 16].decode('ascii', errors='replace')
        ppid = self.parser.read_u32(ep_pa + layout.ppid) if layout.ppid else 0
        if ppid > 65535:
            ppid = 0
        dtb = self.parser.read_u32(ep_pa + layout.dtb)
        peb = self.parser.read_u32(ep_pa + layout.peb) if layout.peb else 0
        create = self.parser.read_u64(ep_pa + 200) if layout.create_time else 0
        exit_t = self.parser.read_u64(ep_pa + 208) if layout.exit_time else 0
        return EProcessInfo(offset=ep_pa, pid=pid, ppid=ppid, name=name, create_time=create, exit_time=exit_t, directory_table_base=dtb, peb_virtual=peb, thread_count=0, handle_count=0, is_wow64=False, active=True)

    def walk_modules(self, layout_hint: str='') -> list[ModuleInfo]:
        ctx = self.locate()
        if ctx is None or not ctx.ps_loaded_module_list_va:
            return []
        modules = []
        head_va = ctx.ps_loaded_module_list_va
        if ctx.arch == 'x86':
            hp = head_va - KERNEL_MIN_X86
            cur = self.parser.read_u32(hp)
            seen = set()
            for _ in range(1024):
                if cur in seen or not _is_kernel_ptr_x86(cur):
                    break
                seen.add(cur)
                ep = cur - KERNEL_MIN_X86
                if ep < 4096 or ep + 64 > self.parser.info.size:
                    break
                dll_base = self.parser.read_u32(ep + 24)
                size_image = self.parser.read_u32(ep + 32)
                full_len = self.parser.read_u16(ep + 36)
                full_buf = self.parser.read_u32(ep + 40)
                base_len = self.parser.read_u16(ep + 44)
                base_buf = self.parser.read_u32(ep + 48)
                full_path = self._read_ustring_x86(full_len, full_buf)
                base_name = self._read_ustring_x86(base_len, base_buf)
                if not base_name and full_path:
                    base_name = full_path.replace('/', '\\').split('\\')[-1]
                if dll_base and base_name:
                    modules.append(ModuleInfo(base=dll_base, size=size_image, name=base_name, full_path=full_path, offset=cur))
                nxt = self.parser.read_u32(ep)
                if nxt == head_va:
                    break
                cur = nxt
        return modules

    def _read_ustring_x86(self, length: int, buffer_va: int) -> str:
        if length <= 0 or length > 1024 or (not _is_kernel_ptr_x86(buffer_va)):
            return ''
        buf_pa = buffer_va - KERNEL_MIN_X86
        if buf_pa < 4096 or buf_pa + length > self.parser.info.size:
            return ''
        data = self.parser.read(buf_pa, length)
        try:
            return data.decode('utf-16-le', errors='replace')
        except Exception:
            return ''

    def scan_pool_processes_x86(self, layout: LayoutProfile) -> list[EProcessInfo]:
        results: dict[int, EProcessInfo] = {}
        body_offsets = (28, 12)
        for off in self.parser.scan(b'Pro'):
            for delta in body_offsets:
                body = off + delta
                if body < 4096 or body + 768 > self.parser.info.size:
                    continue
                if self.parser.read_u8(body) != 3:
                    continue
                size_field = self.parser.read_u16(body + 2)
                if size_field != 27:
                    continue
                if self.parser.read_u8(off + 3) & 15 != 3:
                    continue
                info = self._read_eprocess_x86(body, body, layout)
                if info is None or len(info.name) < 3:
                    continue
                nm = info.name.encode('ascii', errors='replace')
                if not nm.isascii() or not all((32 <= c < 127 for c in nm)):
                    continue
                dtb = info.directory_table_base
                if not dtb or dtb & 4095 or dtb >= self.parser.info.max_physical:
                    continue
                if info.ppid > 65535 or (info.peb_virtual and info.peb_virtual > 2147418111):
                    continue
                results[body] = info
        logger.info(f'PsScan pool-scan: {len(results)} EPROCESS candidates')
        return list(results.values())

    def version_summary(self) -> dict:
        ctx = self.locate()
        if ctx is None:
            return {}
        out = ctx.summary()
        layout = self.derive_layout_x86() if ctx.arch == 'x86' else None
        if layout:
            out['eprocess_layout'] = layout.to_dict()
        return out
__all__ = ['KdbgEngine', 'KdbgContext', 'LayoutProfile', 'decode_pointer', 'ror64']
