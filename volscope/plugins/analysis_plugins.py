"""VolScope plugins exposing static (ASM) and dynamic (trace) analysis."""
from __future__ import annotations
import base64
import json
import logging
from typing import Any
from volscope.plugins import PluginBase, PluginMetadata, PluginResult, register_plugin
logger = logging.getLogger('volscope.plugins.analysis')

@register_plugin
class WindowsAsmScanPlugin(PluginBase):
    """Static ASM analysis over a memory dump: disassemble RWX regions and
    score malicious instruction patterns (PEB walk resolvers, decrypt loops,
    syscall stubs, injection setup, packed blobs)."""
    metadata = PluginMetadata(name='windows.asmscan.AsmScan', description='Static analysis: disassemble executable memory and detect malicious ASM patterns (API resolver stubs, XOR decryptors, syscall gates, injection setup).', category='detection', os_filter='windows', tags=['asm', 'static', 'shellcode'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Offset', 'Rule', 'Severity', 'Category', 'Description']
        from volscope.analysis.static_analyzer import StaticAnalyzer
        analyzer = StaticAnalyzer()
        rows: list[list[Any]] = []
        # scan page-aligned windows of physical memory for decodable shellcode
        page = 4096
        max_phys = getattr(self.parser.info, 'max_physical', 0) or self.parser.info.size
        scanned = 0
        pos = 0
        while pos < max_phys and scanned < 256:
            blob = self.parser.read(pos, page)
            if not blob or blob == b'\x00' * page:
                pos += page
                continue
            scanned += 1
            rep = analyzer.analyze(blob, base_address=pos, arch='x64', region_flags='')
            for f in rep.findings:
                if f.severity in ('critical', 'high'):
                    rows.append([hex(pos + (f.address - pos if f.address >= pos else 0)), f.rule, f.severity, f.category, f.description])
            pos += page * 4  # stride 16KB, cap work
        result.rows = rows[:200]
        result.metadata['pages_scanned'] = scanned
        result.metadata['findings'] = len(rows)
        result.metadata['analyzer'] = 'capstone+rules'
        return result

@register_plugin
class WindowsSandboxPlugin(PluginBase):
    """Sandbox verdict: static ASM + dynamic emu-core trace for a blob.

    Input: base64 blob via plugin kwargs (blob_b64) or a memory region
    (offset/size) read from the dump, emulated with the Rust emu-core when
    built, then merged into a final MALICIOUS/SUSPICIOUS/INCONCLUSIVE
    verdict with MITRE ATT&CK mapping."""
    metadata = PluginMetadata(name='windows.sandbox.Sandbox', description='Static + dynamic sandbox analysis with emu-core trace and final verdict (MITRE-mapped).', category='detection', os_filter='windows', tags=['sandbox', 'dynamic', 'emu'], severity='critical')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Phase', 'Rule', 'Severity', 'Description', 'Verdict']
        blob_b64 = getattr(self, 'blob_b64', None) or (self.kwargs.get('blob_b64') if hasattr(self, 'kwargs') else None)
        offset = getattr(self, 'offset', None) or (self.kwargs.get('offset') if hasattr(self, 'kwargs') else None)
        size = getattr(self, 'size', None) or (self.kwargs.get('size') if hasattr(self, 'kwargs') else None)
        if blob_b64:
            blob = base64.b64decode(blob_b64)
        elif offset is not None and size:
            blob = self.parser.read(int(offset), int(size))
        else:
            blob = self.parser.read(0x1000, 4096)
        from volscope.analysis.static_analyzer import StaticAnalyzer
        from volscope.analysis.dynamic_analyzer import TraceAnalyzer, SandboxVerdict
        sa = StaticAnalyzer()
        static_rep = sa.analyze(blob, base_address=0x1000, arch='x64')
        dyn_dict: dict = {}
        try:
            dyn_dict = self._run_emu(blob)
        except Exception as e:
            logger.info(f'emu-core unavailable: {e}')
        ta = TraceAnalyzer()
        dynamic_rep = ta.analyze_json(dyn_dict.get('trace', [])) if dyn_dict.get('trace') else ta.analyze_steps([])
        merged = SandboxVerdict.merge(static_rep.to_dict(), dynamic_rep.to_dict())
        for f in static_rep.findings:
            result.rows.append(['static', f.rule, f.severity, f.description, ''])
        for f in dynamic_rep.findings:
            result.rows.append(['dynamic', f.rule, f.severity, f.description, ''])
        result.rows.append(['merged', 'sandbox_verdict', merged['verdict'], f"score={merged['score']} confidence={merged['confidence']}", merged['verdict']])
        result.metadata['entropy'] = round(static_rep.entropy, 3)
        result.metadata['instruction_count'] = static_rep.instruction_count
        result.metadata['mitre_attack'] = merged['mitre_attack']
        result.metadata['verdict'] = merged['verdict']
        result.metadata['confidence'] = merged['confidence']
        return result

    def _run_emu(self, blob: bytes) -> dict:
        from pathlib import Path
        binary = Path(__file__).resolve().parents[2] / 'emu' / 'rust-core' / 'target' / 'release' / 'volscope-emu-core'
        if not binary.exists():
            return {}
        import subprocess
        inp = {'op': 'map', 'base': 0x400000, 'prot': 'rwx', 'unbacked': True, 'hex': blob.hex()}
        run = {'op': 'run', 'entry': 0x400000, 'rsp': 0xFFFF0000, 'max_steps': 2000}
        proc = subprocess.run([str(binary)], input=(json.dumps(inp) + '\n' + json.dumps(run) + '\n').encode(), capture_output=True, timeout=30)
        lines = [json.loads(l) for l in proc.stdout.decode().splitlines() if l.strip().startswith('{')]
        return next((l for l in lines if 'trace' in l), {})
__all__ = ['WindowsAsmScanPlugin', 'WindowsSandboxPlugin']
