"""Bus adapters: wrap existing tools as DFIR-Bus nodes without touching their code.

- CLIToolAdapter: wraps any CLI binary (yara, tshark, vol, capa, strings)
  with injection-safe exec (create_subprocess_exec, no shell), streaming
  output line-by-line over the bus, path allow-lists and timeouts.
- VolscopeBridge: exposes VolScope plugins/scan as bus RPC methods.
- EmuCoreBridge: runs the Rust emu-core decoder (x86/x64) over the bus.
- GhidraHeadlessAdapter: drives analyzeHeadless for static analysis.
- UnicornAdapter: emulates decryptor slices with unicorn.

Heavy work runs in the executor so the bus recv loop never blocks.
"""
from __future__ import annotations
import asyncio
import json
import logging
import os
import shlex
import shutil
from pathlib import Path
from typing import Optional
from volscope.bus.node import ToolNode
logger = logging.getLogger('volscope.bus.adapters')

class CLIToolAdapter:
    """Wrap one CLI binary as a bus node with two methods: run, stream.

    run:      exec and return full stdout/stderr/exit_code (json optional)
    stream:   exec and emit each output line as a bus event topic
    Security: create_subprocess_exec with an argv list (never shell=True),
    validated target paths restricted to allow-listed evidence dirs, hard
    timeout, MAX output bytes to keep the router memory bounded.
    """

    def __init__(self, node_name: str, binary_path: str, allowed_dirs: list[str] | None=None, method_suffix: str=''):
        self.binary = binary_path
        if not shutil.which(binary_path) and not Path(binary_path).exists():
            logger.warning(f'binary not found for adapter {node_name}: {binary_path}')
        self.allowed_dirs = [Path(d).resolve() for d in (allowed_dirs or ['/tmp', '/var/dfir'])]
        self.node = ToolNode(node_name, methods={f'run{method_suffix}': self.rpc_run, f'stream{method_suffix}': self.rpc_stream})

    def _validate_path(self, file_path: str) -> str:
        p = Path(file_path).resolve()
        if not any((p == d or d in p.parents for d in self.allowed_dirs)):
            raise ValueError(f'access denied outside evidence dirs: {p}')
        if not p.exists():
            raise FileNotFoundError(f'target not found: {p}')
        return str(p)

    async def _exec(self, args: list[str], timeout: int=120, max_output: int=16 * 1024 * 1024) -> dict:
        proc = await asyncio.create_subprocess_exec(self.binary, *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return {'exit_code': -1, 'error': f'timeout after {timeout}s'}
        return {'exit_code': proc.returncode, 'stdout': stdout[:max_output].decode('utf-8', errors='replace'), 'stderr': stderr[:max_output].decode('utf-8', errors='replace')}

    async def rpc_run(self, params: dict) -> dict:
        args = list(params.get('args', []))
        target = params.get('target_file')
        if target:
            args.append(self._validate_path(target))
        res = await self._exec(args, timeout=int(params.get('timeout', 120)))
        if params.get('parse_json') and res.get('exit_code') == 0:
            try:
                res['parsed'] = json.loads(res['stdout'])
            except json.JSONDecodeError as e:
                res['parse_error'] = str(e)
        return res

    async def rpc_stream(self, params: dict) -> dict:
        """Stream each stdout line as an event on the topic; emits <topic>.done at end."""
        args = list(params.get('args', []))
        topic = params['emit_topic']
        job_id = params['job_id']
        target = params.get('target_file')
        if target:
            args.append(self._validate_path(target))
        proc = await asyncio.create_subprocess_exec(self.binary, *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        loop = asyncio.get_running_loop()
        line_count = 0
        assert proc.stdout is not None
        while True:
            line = await proc.stdout.readline()
            if not line:
                break
            text = line.decode('utf-8', errors='replace').strip()
            if not text:
                continue
            line_count += 1
            await self.node.emit(topic, {'job_id': job_id, 'seq': line_count, 'line': text})
        await proc.wait()
        await self.node.emit(f'{topic}.done', {'job_id': job_id, 'total': line_count, 'exit_code': proc.returncode})
        return {'status': 'completed', 'total_lines': line_count}

    async def start(self, host: str='127.0.0.1', port: int=9000) -> None:
        await self.node.connect(host=host, port=port)
        logger.info(f"CLI adapter '{self.node.name}' ({self.binary}) online as ID={self.node.node_id}")
        await asyncio.Future()  # serve until cancelled

class VolscopeBridge:
    """Expose VolScope (plugins, detection, SOAR, findings) over the bus.

    Methods:
    - list_plugins / run_plugin / detect_os
    - scan_findings: collect SOAR-style findings from the detection plugins
    - static_analyze: capstone-based malicious ASM analysis of a binary slice
    - vmdetect / cloudscan: VM + cloud artifact scans on a dump
    """

    def __init__(self, case_id: str='default_case', output_dir: str='/tmp/volscope'):
        self.case_id = case_id
        self.node = ToolNode('volscope', methods={'list_plugins': self.list_plugins, 'run_plugin': self.run_plugin, 'detect_os': self.detect_os, 'scan_findings': self.scan_findings, 'static_analyze': self.static_analyze, 'vmdetect': self.vmdetect, 'cloudscan': self.cloudscan}, operator='volscope-bridge', case_id=case_id)
        self._vs = None

    def _volscope(self):
        if self._vs is None:
            from volscope import VolScope
            self._vs = VolScope(output_dir='/tmp/volscope-bus')
        return self._vs

    async def list_plugins(self, params: dict) -> dict:
        return {'plugins': self._volscope().list_plugins()}

    async def run_plugin(self, params: dict) -> dict:
        loop = asyncio.get_running_loop()
        def _run():
            r = self._volscope().run_plugin(params['plugin'], params['dump_path'])
            return {'plugin': r.plugin_name, 'columns': r.columns, 'rows': r.rows[:int(params.get('max_rows', 200))], 'error': r.error, 'metadata': r.metadata}
        return await loop.run_in_executor(None, _run)

    async def detect_os(self, params: dict) -> dict:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._volscope().detect_os, params['dump_path'])

    async def scan_findings(self, params: dict) -> dict:
        loop = asyncio.get_running_loop()

        def _collect():
            findings = self._volscope().collect_soar_findings(params['dump_path'])
            return {'findings': findings, 'count': len(findings)}
        return await loop.run_in_executor(None, _collect)

    async def static_analyze(self, params: dict) -> dict:
        """Analyze a raw binary slice for malicious ASM patterns (capstone)."""
        import base64
        from volscope.analysis.static_analyzer import StaticAnalyzer
        blob = base64.b64decode(params['blob_b64'])
        analyzer = StaticAnalyzer()
        report = analyzer.analyze(blob, base_address=int(params.get('base_address', 0), 16), arch=params.get('arch', 'x64'))
        return report.to_dict()

    async def vmdetect(self, params: dict) -> dict:
        loop = asyncio.get_running_loop()

        def _run():
            r = self._volscope().run_plugin('windows.vmdetect.VmDetect', params['dump_path'])
            return {'verdict': r.metadata.get('verdict', ''), 'rows': r.rows[:50], 'counts': r.metadata.get('artifact_counts', {})}
        return await loop.run_in_executor(None, _run)

    async def cloudscan(self, params: dict) -> dict:
        loop = asyncio.get_running_loop()

        def _run():
            out = {}
            for name in ('cloud.instance.InstanceArtifacts', 'cloud.docker.ContainerArtifacts', 'cloud.k8s.K8sSecrets'):
                r = self._volscope().run_plugin(name, params['dump_path'])
                out[name] = {'count': len(r.rows), 'rows': r.rows[:25]}
            return out
        return await loop.run_in_executor(None, _run)

    async def start(self, host: str='127.0.0.1', port: int=9000) -> None:
        await self.node.connect(host=host, port=port)
        logger.info(f'volscope bridge online as ID={self.node.node_id}')
        await asyncio.Future()

class EmuCoreBridge:
    """Bridge to the Rust emu-core x86/x64 decoder (emu/rust-core)."""

    def __init__(self, binary_path: Optional[str]=None, case_id: str='default_case'):
        root = Path(__file__).resolve().parents[3]
        self.binary = binary_path or str(root / 'emu' / 'rust-core' / 'target' / 'release' / 'volscope-emu-core')
        self.node = ToolNode('emu_core', methods={'emulate': self.rpc_emulate, 'decode_instruction': self.rpc_decode}, operator='emu-bridge', case_id=case_id)

    def _available(self) -> bool:
        return Path(self.binary).exists()

    async def rpc_emulate(self, params: dict) -> dict:
        if not self._available():
            return {'error': f'emu-core binary not built: {self.binary}'}
        import base64
        code = base64.b64decode(params['code_b64'])
        entry = int(params.get('entry', hex(int.from_bytes(code[:1], 'little') * 0 or 0x400000), 16), 16) if isinstance(params.get('entry'), str) else params.get('entry', 0x400000)
        inp = {'op': 'map', 'base': 0x400000, 'prot': 'rwx', 'unbacked': True, 'hex': code.hex()}
        run = {'op': 'run', 'entry': 0x400000, 'rsp': 0xFFFF0000, 'max_steps': int(params.get('max_steps', 5000))}
        proc = await asyncio.create_subprocess_exec(self.binary, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        payload = (json.dumps(inp) + '\n' + json.dumps(run) + '\n').encode()
        out, err = await proc.communicate(payload)
        try:
            lines = [json.loads(l) for l in out.decode().splitlines() if l.strip()]
            trace_line = next((l for l in lines if 'trace' in l), {'trace': []})
            return {'trace': trace_line['trace'], 'raw': out.decode()[:4000]}
        except Exception as e:
            return {'error': f'emu-core parse failed: {e}', 'stderr': err.decode()[:500]}

    async def rpc_decode(self, params: dict) -> dict:
        """Decode a handful of instructions without executing them."""
        from volscope.analysis.static_analyzer import StaticAnalyzer
        import base64
        blob = base64.b64decode(params['blob_b64'])
        sa = StaticAnalyzer()
        dis = sa.disassemble(blob, base_address=int(params.get('base_address', 0), 16), arch=params.get('arch', 'x64'), count=int(params.get('count', 16)))
        return {'instructions': [d.to_dict() for d in dis]}

    async def start(self, host: str='127.0.0.1', port: int=9000) -> None:
        await self.node.connect(host=host, port=port)
        logger.info(f'emu-core bridge online as ID={self.node.node_id} (binary={self.binary})')
        await asyncio.Future()

class GhidraHeadlessAdapter:
    """Ghidra headless adapter: analyze binaries pushed via sample.handoff.

    Requires GHIDRA_HEADLESS set; the analysis runs in an executor thread so
    the bus loop stays responsive. When Ghidra is absent the method reports
    unavailable so callers can fall back to volscope's built-in analyzer.
    """

    ARCH_MAP = {'x86_64': 'x86:LE:64:default', 'x86': 'x86:LE:32:default', 'arm64': 'AARCH64:LE:64:v8A', 'arm': 'ARM:LE:32:v8'}

    def __init__(self, headless: Optional[str]=None, script_dir: str='', case_id: str='default_case'):
        self.headless = headless or os.environ.get('GHIDRA_HEADLESS', 'analyzeHeadless')
        self.script_dir = script_dir or os.environ.get('GHIDRA_SCRIPT_DIR', '')
        self.node = ToolNode('ghidra_headless', methods={'analyze_sample': self.rpc_analyze}, operator='rev-ghidra', case_id=case_id)

    async def rpc_analyze(self, params: dict) -> dict:
        if not shutil.which(self.headless):
            return {'error': 'ghidra headless not available on this host; use volscope static_analyze'}
        import tempfile
        loop = asyncio.get_running_loop()

        def _run():
            with tempfile.TemporaryDirectory() as proj:
                cmd = [self.headless, proj, 'TempDFIRProj', '-import', params['sample_path'], '-processor', self.ARCH_MAP.get(params.get('arch', 'x86_64'), 'x86:LE:64:default'), '-deleteProject']
                proc = __import__('subprocess').run(cmd, capture_output=True, text=True, timeout=300)
                return {'exit_code': proc.returncode, 'stdout': proc.stdout[-2000:], 'stderr': proc.stderr[-2000:]}
        return await loop.run_in_executor(None, _run)

    async def start(self, host: str='127.0.0.1', port: int=9000) -> None:
        await self.node.connect(host=host, port=port)
        logger.info(f'ghidra adapter online as ID={self.node.node_id}')
        await asyncio.Future()

class UnicornAdapter:
    """Unicorn-based decryptor emulation node (optional dependency).

    rpc emulate_decrypt: maps shellcode + input buffer, sets Win64 calling
    convention args (RCX=buf, RDX=len), runs and returns the decrypted bytes.
    """

    def __init__(self, case_id: str='default_case'):
        self.node = ToolNode('unicorn_emu', methods={'emulate_decrypt': self.rpc_emulate}, operator='rev-unicorn', case_id=case_id)
        self._have = None

    def _unicorn(self):
        if self._have is None:
            try:
                import unicorn  # noqa
                self._have = True
            except ImportError:
                self._have = False
        return self._have

    async def rpc_emulate(self, params: dict) -> dict:
        if not self._unicorn():
            return {'error': 'unicorn-engine not installed; use emu_core instead'}
        import base64
        loop = asyncio.get_running_loop()
        code = base64.b64decode(params['code_b64'])
        buf = base64.b64decode(params.get('input_b64', ''))

        def _run():
            from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
            from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RCX, UC_X86_REG_RDX
            CODE_ADDR, STACK_ADDR, DATA_ADDR, PAGE = 0x1000000, 0x2000000, 0x3000000, 0x100000
            mu = Uc(UC_ARCH_X86, UC_MODE_64)
            mu.mem_map(CODE_ADDR, PAGE)
            mu.mem_map(STACK_ADDR, PAGE)
            mu.mem_map(DATA_ADDR, PAGE)
            mu.mem_write(CODE_ADDR, code)
            mu.mem_write(DATA_ADDR, buf)
            mu.reg_write(UC_X86_REG_RSP, STACK_ADDR + PAGE - 0x100)
            mu.reg_write(UC_X86_REG_RCX, DATA_ADDR)
            mu.reg_write(UC_X86_REG_RDX, len(buf))
            try:
                mu.emu_start(CODE_ADDR, CODE_ADDR + len(code), count=int(params.get('max_insns', 50000)))
                out = bytes(mu.mem_read(DATA_ADDR, len(buf)))
                return {'decrypted_b64': base64.b64encode(out).decode(), 'decrypted_ascii': out.decode('utf-8', errors='replace')}
            except Exception as e:
                return {'error': str(e)}
        return await loop.run_in_executor(None, _run)

    async def start(self, host: str='127.0.0.1', port: int=9000) -> None:
        await self.node.connect(host=host, port=port)
        logger.info(f'unicorn adapter online as ID={self.node.node_id}')
        await asyncio.Future()
__all__ = ['CLIToolAdapter', 'VolscopeBridge', 'EmuCoreBridge', 'GhidraHeadlessAdapter', 'UnicornAdapter']
