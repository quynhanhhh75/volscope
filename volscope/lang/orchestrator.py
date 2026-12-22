from __future__ import annotations
import hashlib
import logging
import os
import re
import struct
import time
from pathlib import Path
from typing import Any, Callable, Optional
from volscope.lang.transpiler import StructDef, parse_structs, read_struct_from_bytes, safe_exec, transpile_to_python, strip_comments
from volscope.crypto import primitives as crypto_prims
from volscope.network.detector import shannon_entropy
logger = logging.getLogger('volscope.lang')
RE_HUNT_SIG = re.compile('hunt\\s+"([^"]+)"\\s*\\{([^}]*)\\}', re.S)

class _AttrDict(dict):

    def __getattr__(self, item: str) -> Any:
        try:
            return self[item]
        except KeyError as e:
            raise AttributeError(item) from e

class VlsContext:

    def __init__(self, parser=None, engine=None, output_dir: str='/tmp/volscope/vls'):
        self.parser = parser
        self.engine = engine
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.alerts: list[dict] = []
        self.re_reports: list[dict] = []
        self.structs: dict[str, StructDef] = {}
        self._vat_cache: dict[int, Any] = {}

    def bind_structs(self, structs: dict[str, StructDef]) -> None:
        self.structs.update(structs)

    def emit(self, severity: str, data: dict) -> None:
        entry = {'severity': severity, 'ts_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), **data}
        self.alerts.append(entry)

    def save_artifact(self, name: str, data: bytes) -> str:
        safe = re.sub('[^A-Za-z0-9_.-]', '_', name)
        path = self.output_dir / safe
        path.write_bytes(data)
        return str(path)

class VolScopeLangHub:

    def __init__(self, base_dir: str='.', output_dir: str='/tmp/volscope/vls'):
        self.base_dir = Path(base_dir)
        self.output_dir = output_dir
        self.structs: dict[str, StructDef] = {}
        self.decoders: dict[str, Callable] = {}
        self.hunt_scripts: dict[str, Callable] = {}
        self.re_scripts: dict[str, Callable] = {}
        self.ctx: Optional[VlsContext] = None
        self.loaded_files: list[str] = []

    def load_dir(self, directory: str | Path | None=None) -> None:
        directory = Path(directory) if directory else self.base_dir
        if not directory.exists():
            return
        for p in sorted(directory.rglob('*')):
            if p.suffix.lower() in ('.vls', '.vlss', '.vlscr', '.vlsr') and p.is_file():
                try:
                    self.load_file(str(p))
                except Exception as e:
                    logger.warning(f'Failed to load {p}: {e}')

    def load_file(self, path: str) -> str:
        source = Path(path).read_text(encoding='utf-8')
        ext = Path(path).suffix.lower()
        kind = {'.vls': 'profile', '.vlss': 'script', '.vlscr': 'crypto', '.vlsr': 'reverse'}[ext]
        if kind == 'profile':
            self._load_profile(source, path)
        elif kind == 'script':
            self._load_vlss(source, path)
        elif kind == 'crypto':
            self._load_vlscr(source, path)
        elif kind == 'reverse':
            self._load_vlsr(source, path)
        self.loaded_files.append(path)
        return kind

    def _load_profile(self, source: str, path: str) -> None:
        structs = parse_structs(source)
        self.structs.update(structs)
        if self.ctx:
            self.ctx.bind_structs(structs)
        logger.info(f'.vls profile loaded {len(structs)} struct from {path}')

    def _ensure_ctx(self, parser=None) -> VlsContext:
        if self.ctx is None:
            self.ctx = VlsContext(parser=parser, output_dir=self.output_dir)
        if parser is not None and self.ctx.parser is None:
            self.ctx.parser = parser
        self.ctx.bind_structs(self.structs)
        return self.ctx

    def _sandbox_base(self, ctx: VlsContext) -> dict[str, Any]:
        parser = ctx.parser
        engine = ctx.engine

        def read_va(va: int, size: int) -> bytes:
            if parser is None:
                return b''
            vat = engine.get_vat() if engine else None
            if vat is not None:
                return vat.read_virt(va, size)
            return parser.read(va, size)

        def read_pa(off: int, size: int) -> bytes:
            if parser is None:
                return b''
            return parser.read(off, size)

        def read_struct_t(name: str, va_or_off: int) -> dict:
            sd = ctx.structs.get(name)
            if sd is None:
                raise KeyError(f'Struct not declared in .vls')
            vat = engine.get_vat() if engine else None
            data = read_va(va_or_off, sd.size()) if vat is not None else read_pa(va_or_off, sd.size())
            return read_struct_from_bytes(sd, data)

        def scan_pattern(region: bytes, pattern: bytes | str) -> list[int]:
            if isinstance(pattern, str):
                pattern = re.sub('\\s+', '', pattern)
                pattern = bytes.fromhex(pattern)
            hits = []
            pos = 0
            while True:
                idx = region.find(pattern, pos)
                if idx < 0:
                    break
                hits.append(idx)
                pos = idx + 1
            return hits

        def calc_entropy(data: bytes) -> float:
            return shannon_entropy(data.decode('latin-1', errors='ignore')) if data else 0.0

        class CryptoBridge:
            xor = staticmethod(crypto_prims.xor)
            rc4 = staticmethod(crypto_prims.rc4)
            aes_cbc = staticmethod(crypto_prims.aes_cbc)
            chacha20 = staticmethod(crypto_prims.chacha20)
            lznt1 = staticmethod(crypto_prims.lznt1)
            zlib = staticmethod(crypto_prims.zlib_decompress)
            rotate_xor_counter = staticmethod(crypto_prims.rotate_xor_counter)

            @staticmethod
            def list_decoders() -> list[str]:
                return list(self.decoders.keys())

            @staticmethod
            def run(name: str, data: bytes, key: Any) -> bytes:
                return self.run_decoder(name, data, key)

        def lang_of(pid_or_name: Any) -> str:
            try:
                from volscope.windows.langdetect import LangDetectEngine
                if parser is None:
                    return ''
                fp = LangDetectEngine.fingerprint_region(parser.read(0, 0)) if False else None
                eng = LangDetectEngine(parser)
                result = eng.run()
                for row in result.get('rows', []):
                    if str(pid_or_name) in (str(row.get('pid')), str(row.get('process'))):
                        return row['lang']
            except Exception:
                pass
            return ''

        def correlate_pcap(sockets: Any, pcap_path: str='') -> dict:
            if not pcap_path:
                return {'note': 'No PCAP to correlate'}
            from volscope.network.detector import NetworkDetector
            return NetworkDetector().analyze(pcap_path)
        return {'__builtins__': {'len': len, 'range': range, 'min': min, 'max': max, 'abs': abs, 'round': round, 'int': int, 'str': str, 'bytes': bytes, 'bytearray': bytearray, 'list': list, 'dict': dict, 'sum': sum, 'sorted': sorted, 'set': set, 'enumerate': enumerate, 'float': float, 'zip': zip}, 'read_va': read_va, 'read_pa': read_pa, 'read_u8': lambda va: read_va(va, 1)[0] if read_va(va, 1) else 0, 'read_u16': lambda va: int.from_bytes(read_va(va, 2), 'little'), 'read_u32': lambda va: int.from_bytes(read_va(va, 4), 'little'), 'read_u64': lambda va: int.from_bytes(read_va(va, 8), 'little'), 'read_str': lambda va, n=64: read_va(va, n).split(b'\x00')[0].decode('latin-1', errors='replace'), 'read_wstr': lambda va, n=128: read_va(va, n * 2).decode('utf-16-le', errors='replace').split('\x00')[0], 'read_struct_bytes': lambda name, buf: read_struct_from_bytes(ctx.structs[name], buf) if name in ctx.structs else {}, 'read_struct_t': read_struct_t, 'scan_bytes': scan_pattern, 'scan_xor_tlv': lambda region, keys, pattern: _scan_xor_tlv(region, keys, pattern), 'calc_entropy': calc_entropy, 'lang_of': lang_of, 'correlate_pcap': correlate_pcap, 'emit': ctx.emit, 'emit_alert': lambda sev, data: ctx.emit(sev, data), 'emit_re_report': lambda r: ctx.re_reports.append(r), 'save_artifact': ctx.save_artifact, 'crypto': CryptoBridge(), 'hashlib_sha256': lambda b: hashlib.sha256(b).hexdigest(), 'hex': hex, 'print': lambda *a, **k: logger.info(' '.join((str(x) for x in a)))}

    def _load_vlss(self, source: str, path: str) -> None:
        ctx = self._ensure_ctx()
        structs = parse_structs(source)
        if structs:
            self.structs.update(structs)
            ctx.bind_structs(structs)
        env = self._sandbox_base(ctx)
        env.update({'__file__': path})
        name_matches = re.search('plugin\\s+"([^"]+)"', source)
        script_name = name_matches.group(1) if name_matches else Path(path).stem
        safe_exec(source, env, filename=path)
        self.hunt_scripts[script_name] = env.get('on_process') if env.get('on_process') else None
        hooks = {'on_process': env.get('on_process'), 'on_packet': env.get('on_packet'), 'on_dump': env.get('on_dump')}
        self.hunt_scripts[script_name] = {k: v for k, v in hooks.items() if callable(v)}
        if not self.hunt_scripts[script_name]:
            self.hunt_scripts.pop(script_name, None)
        logger.info(f'.vlss loaded plugin {script_name} ({len(self.hunt_scripts)} hunt scripts)')

    def _load_vlscr(self, source: str, path: str) -> None:
        ctx = self._ensure_ctx()
        src = strip_comments(source)
        pattern = re.compile('decoder\\s+"([^"]+)"\\s*\\{[^}]*\\}\\s*(fn\\s+decrypt\\s*\\([^)]*\\)[^{]*\\{[\\s\\S]*?\\n\\})', re.M)
        matcheses = list(pattern.finditer(src))
        if not matcheses:
            matcheses = [(None, src)]
            matcheses = [(type('M', (), {'group': staticmethod(lambda i, s=src: s if i else '')})(), src)]
        env = self._sandbox_base(ctx)
        env['list'] = list
        env['bytearray'] = bytearray
        for matches in matcheses:
            dec_name = matches.group(1) if hasattr(matches, 'group') and matches.group(1) else Path(path).stem
            fn_code = matches.group(2) if hasattr(matches, 'group') and matches.group(1) else src
            env2 = dict(env)
            env2['__file__'] = path
            safe_exec(fn_code, env2, filename=path)
            if callable(env2.get('decrypt')):
                self.decoders[dec_name] = env2['decrypt']
            if callable(env2.get('decrypt_with_key')) or callable(env2.get('decrypt')):
                pass
        logger.info(f'.vlscr loaded {list(self.decoders.keys())}')

    def _load_vlsr(self, source: str, path: str) -> None:
        ctx = self._ensure_ctx()
        name_matches = re.search('reverse\\s+"([^"]+)"', source)
        re_name = name_matches.group(1) if name_matches else Path(path).stem
        env = self._sandbox_base(ctx)

        def find_rip_relative_refs(buf: bytes, base_va: int) -> list[dict]:
            refs = []
            for i in range(len(buf) - 7):
                if buf[i] in (72, 76) and buf[i + 1] == 141 and (buf[i + 2] in (5, 13, 21, 29)):
                    disp = struct.unpack_from('<i', buf, i + 3)[0]
                    target = base_va + i + 7 + disp
                    if 65536 < target < 140737488355327:
                        refs.append({'instr_va': base_va + i, 'key_addr': target, 'data_addr': target + 16})
            return refs
        env['find_rip_relative_refs'] = find_rip_relative_refs
        env['__file__'] = path
        safe_exec(source, env, filename=path)
        if callable(env.get('analyze_region')):
            self.re_scripts[re_name] = env['analyze_region']
        if callable(env.get('analyze_dump')):
            self.re_scripts[re_name + '_dump'] = env['analyze_dump']
        logger.info(f'.vlsr loaded {re_name}')

    def run_decoder(self, name: str, data: bytes, key: Any) -> bytes:
        if name not in self.decoders:
            raise KeyError(f"Not found decoder '{name}' in  file .vlscr")
        try:
            return self.decoders[name](data, key)
        except Exception as e:
            logger.debug(f'decoder {name} error: {e}')
            return b''

    def run_on_process(self, proc_obj: Any, parser=None) -> list[dict]:
        ctx = self._ensure_ctx(parser)
        ctx.alerts.clear()
        if isinstance(proc_obj, dict) and (not isinstance(proc_obj, _AttrDict)):
            proc_obj = _AttrDict(proc_obj)
        for name, hooks in self.hunt_scripts.items():
            hook = hooks.get('on_process')
            if hook:
                try:
                    hook(proc_obj)
                except Exception as e:
                    logger.warning(f'.vlss {name} error running on_process: {e}')
        return list(ctx.alerts)

    def run_on_region(self, proc_obj: Any, vad: Any, parser=None) -> list[dict]:
        ctx = self._ensure_ctx(parser)
        if isinstance(proc_obj, dict) and (not isinstance(proc_obj, _AttrDict)):
            proc_obj = _AttrDict(proc_obj)
        if isinstance(vad, dict) and (not isinstance(vad, _AttrDict)):
            vad = _AttrDict(vad)
        for name, fn in list(self.re_scripts.items()):
            try:
                fn(proc_obj, vad)
            except Exception as e:
                logger.warning(f'.vlsr {name} error: {e}')
        return list(ctx.re_reports)

    def run_target(self, target: str='', parser_path: str='') -> dict:
        if parser_path:
            from volscope.parser import open_parser
            from volscope.windows.kdbg import KdbgEngine
            parser = open_parser(parser_path)
            try:
                self.ctx = VlsContext(parser=parser, engine=KdbgEngine(parser), output_dir=self.output_dir)
                self.ctx.bind_structs(self.structs)
                alerts = []
                procs = []
                if self.ctx.engine:
                    lay = self.ctx.engine.derive_layout_x86()
                    if lay:
                        for p in self.ctx.engine.walk_processes(lay):
                            procs.append({'pid': p.pid, 'name': p.name, 'offset': hex(p.offset), 'dtb': hex(p.directory_table_base), 'peb': hex(p.peb_virtual)})
                for proc in procs:
                    alerts.extend(self.run_on_process(proc, parser=parser))
                return {'target': parser_path, 'processes': len(procs), 'alerts': alerts, 'decoders': list(self.decoders.keys()), 'scripts': list(self.hunt_scripts.keys()), 're_scripts': list(self.re_scripts.keys())}
            finally:
                parser.close()
        return {'loaded_files': self.loaded_files, 'decoders': list(self.decoders.keys()), 'scripts': list(self.hunt_scripts.keys()), 're_scripts': list(self.re_scripts.keys()), 'structs': [n for n in self.structs]}

def _scan_xor_tlv(region: bytes, keys: list[int], pattern: bytes) -> dict:
    for key in keys:
        dec = bytes((b ^ key for b in region))
        idx = dec.find(pattern)
        if idx >= 0:
            return {'found': True, 'key': key, 'offset': idx, 'decrypted_data': dec[max(0, idx - 4):idx + 1024]}
    return {'found': False}
__all__ = ['VolScopeLangHub', 'VlsContext', 'StructDef']
