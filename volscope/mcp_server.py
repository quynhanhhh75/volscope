import json
import logging
import os
import sys
from pathlib import Path
from typing import Any
logger = logging.getLogger('volscope.mcp')
PROTOCOL_VERSION = '2024-11-05'
SERVER_INFO = {'name': 'volscope-mcp', 'version': '1.0.0'}

class VolScopeMCPServer:

    def __init__(self, name: str='volscope-mcp'):
        self.name = name
        self.tools = self._build_tools()

    def _build_tools(self) -> dict[str, dict]:
        return {'inspect_dump': {'description': 'Return OS info, kernel build, dump type, KDBG/KPCR and KdDebuggerEnabled state.', 'inputSchema': {'type': 'object', 'properties': {'file_path': {'type': 'string'}}, 'required': ['file_path']}, 'handler': self._tool_inspect_dump}, 'hunt_anomalies': {'description': 'Fast PsList + PsXview (DKOM) + Malfind + NetScan pass, returns only anomalies to save tokens.', 'inputSchema': {'type': 'object', 'properties': {'file_path': {'type': 'string'}, 'max_time_sec': {'type': 'integer', 'default': 120}}, 'required': ['file_path']}, 'handler': self._tool_hunt_anomalies}, 'correlate_network': {'description': 'Cross-reference sockets in RAM against PCAP streams, returns PIDs talking to C2 beacons.', 'inputSchema': {'type': 'object', 'properties': {'dump_path': {'type': 'string'}, 'pcap_path': {'type': 'string'}}, 'required': ['dump_path', 'pcap_path']}, 'handler': self._tool_correlate_network}, 'dump_process_memory': {'description': 'Extract memory regions (VA or physical) of a PID to a .bin file for manual reverse engineering.', 'inputSchema': {'type': 'object', 'properties': {'dump_path': {'type': 'string'}, 'pid': {'type': 'integer'}, 'address': {'type': 'string'}, 'size': {'type': 'integer', 'default': 4096}}, 'required': ['dump_path', 'pid', 'address']}, 'handler': self._tool_dump_process_memory}, 'registry_printkey': {'description': 'Read registry keys from an offline hive file or from RAM; for persistence triage.', 'inputSchema': {'type': 'object', 'properties': {'hive_path': {'type': 'string'}, 'key_path': {'type': 'string', 'default': ''}}, 'required': ['hive_path']}, 'handler': self._tool_registry_printkey}, 'c2_scan': {'description': 'Extract C2 configs (Cobalt Strike, Sliver, BRc4, Havoc, Mythic, Empire) from RAM.', 'inputSchema': {'type': 'object', 'properties': {'file_path': {'type': 'string'}}, 'required': ['file_path']}, 'handler': self._tool_c2_scan}, 'lang_scan': {'description': 'Detect language/runtime (Go/Rust/.NET/Python/Nim) per process and find Go implants.', 'inputSchema': {'type': 'object', 'properties': {'file_path': {'type': 'string'}}, 'required': ['file_path']}, 'handler': self._tool_lang_scan}, 'disk_triage': {'description': 'Parse NTFS disk images: MFT, directory tree, file extraction (registry hives, prefetch, event logs).', 'inputSchema': {'type': 'object', 'properties': {'image_path': {'type': 'string'}, 'limit': {'type': 'integer', 'default': 100}}, 'required': ['image_path']}, 'handler': self._tool_disk_triage}, 'vls_run': {'description': 'Load and run .vlss/.vlscr/.vlsr scripts against a memory dump or data region.', 'inputSchema': {'type': 'object', 'properties': {'script_path': {'type': 'string'}, 'target': {'type': 'string', 'default': ''}}, 'required': ['script_path']}, 'handler': self._tool_vls_run}}

    def list_tools(self) -> list[dict]:
        out = []
        for name, spec in self.tools.items():
            out.append({'name': name, 'description': spec['description'], 'inputSchema': spec['inputSchema']})
        return out

    def list_resources(self) -> list[dict]:
        return [{'uri': 'volscope://docs/overview', 'name': 'VolScope overview', 'mimeType': 'text/markdown'}]

    def read_resource(self, uri: str) -> str:
        if uri == 'volscope://docs/overview':
            return 'VolScope MCP exposes DFIR tools for memory dumps, PCAP analysis, registry parsing and disk triage. Call hunt_anomalies first for triage.'
        raise KeyError(uri)

    def call_tool(self, name: str, arguments: dict) -> dict:
        spec = self.tools.get(name)
        if spec is None:
            raise KeyError(f'Tool does not exist: {name}')
        return spec['handler'](**arguments or {})

    def _validate_file(self, path: str) -> Path:
        p = Path(path)
        if not p.is_file():
            raise FileNotFoundError(f'File does not exist: {path}')
        return p

    def _tool_inspect_dump(self, file_path: str) -> dict:
        self._validate_file(file_path)
        from volscope.parser import open_parser
        from volscope.windows.kdbg import KdbgEngine
        parser = open_parser(file_path)
        try:
            info = {'path': str(parser.path), 'size': parser.info.size, 'format': parser.info.format}
            eng = KdbgEngine(parser)
            ctx = eng.locate()
            if ctx:
                info['kdbg'] = ctx.summary()
                if ctx.arch == 'x86':
                    lay = eng.derive_layout_x86()
                    if lay:
                        info['eprocess_layout'] = lay.to_dict()
                        procs = eng.walk_processes(lay)
                        info['process_count_pslist'] = len(procs)
            else:
                info['kdbg'] = None
                from volscope.windows.runner import WindowsPluginRunner
                runner = WindowsPluginRunner(parser)
                kusd = runner.detect_kusd()
                info['os'] = kusd.windows_version if kusd else 'unknown'
            return info
        finally:
            parser.close()

    def _tool_hunt_anomalies(self, file_path: str, max_time_sec: int=120) -> dict:
        self._validate_file(file_path)
        from volscope.parser import open_parser
        from volscope.windows.psxview import PsXviewEngine
        from volscope.windows.vad import MalfindEngine
        parser = open_parser(file_path)
        out: dict = {}
        try:
            try:
                out['psxview'] = PsXviewEngine(parser).run()
            except Exception as e:
                out['psxview'] = {'error': str(e)}
            try:
                malfind = MalfindEngine(parser).run()
                out['malfind'] = {'scanned_processes': malfind.get('scanned_processes', 0), 'findings': malfind.get('findings', [])[:20]}
            except Exception as e:
                out['malfind'] = {'error': str(e)}
            out['anomaly_summary'] = {'dkom_hidden': len(out.get('psxview', {}).get('hidden_dkom', []) or []), 'malfind_regions': len(out.get('malfind', {}).get('findings', []) or [])}
            return out
        finally:
            parser.close()

    def _tool_correlate_network(self, dump_path: str, pcap_path: str) -> dict:
        self._validate_file(dump_path)
        self._validate_file(pcap_path)
        from volscope.parser import open_parser
        from volscope.network.detector import correlate_network
        parser = open_parser(dump_path)
        try:
            return correlate_network(parser, pcap_path)
        finally:
            parser.close()

    def _tool_dump_process_memory(self, dump_path: str, pid: int, address: str, size: int=4096, output_dir: str='') -> dict:
        self._validate_file(dump_path)
        va = int(address, 0)
        size = max(16, min(int(size), 4 * 1024 * 1024))
        from volscope.parser import open_parser
        from volscope.windows.kdbg import KdbgEngine
        parser = open_parser(dump_path)
        try:
            eng = KdbgEngine(parser)
            lay = eng.derive_layout_x86()
            if lay is None:
                raise RuntimeError('This build supports Windows x86 dumps with KDBG only')
            target = None
            for proc in eng.walk_processes(lay):
                if proc.pid == pid:
                    target = proc
                    break
            if target is None or not target.directory_table_base:
                raise LookupError(f'PID not found or missing DTB')
            from volscope.windows.paging86 import X86Translator, detect_pae_mode
            tr = X86Translator(parser, target.directory_table_base, detect_pae_mode(parser, target.directory_table_base))
            data = tr.read_virt(va, size)
            out_dir = Path(output_dir) if output_dir else Path('/tmp/volscope/mcp_dump')
            out_dir.mkdir(parents=True, exist_ok=True)
            out_path = out_dir / f'pid{pid}_{va:x}_{size}.bin'
            out_path.write_bytes(data)
            import hashlib
            return {'pid': pid, 'address': hex(va), 'size': len(data), 'output': str(out_path), 'sha256': hashlib.sha256(data).hexdigest(), 'head_hex': data[:32].hex()}
        finally:
            parser.close()

    def _tool_registry_printkey(self, hive_path: str, key_path: str='') -> dict:
        self._validate_file(hive_path)
        from volscope.windows.registry import HiveParser
        hive = HiveParser(Path(hive_path).read_bytes(), name=os.path.basename(hive_path))
        if not hive.valid:
            raise ValueError('Not a valid registry hive (missing regf magic)')
        if key_path:
            got = hive.get_key(key_path)
            if got is None:
                raise LookupError(f'Key does not exist: {key_path}')
            return {'path': got['path'], 'values': [v.to_dict() for v in got['values']]}
        subkeys = hive.list_subkeys('')
        return {'root_subkeys': subkeys}

    def _tool_c2_scan(self, file_path: str) -> dict:
        self._validate_file(file_path)
        from volscope.parser import open_parser
        from volscope.windows.langdetect import C2ScanEngine
        parser = open_parser(file_path)
        try:
            return {'findings': C2ScanEngine(parser).hunt()}
        finally:
            parser.close()

    def _tool_lang_scan(self, file_path: str) -> dict:
        self._validate_file(file_path)
        from volscope.parser import open_parser
        from volscope.windows.langdetect import LangDetectEngine
        parser = open_parser(file_path)
        try:
            eng = LangDetectEngine(parser)
            return {'process_langs': eng.run().get('rows', []), 'go_implants': eng.scan_dump_go_implants()[:10]}
        finally:
            parser.close()

    def _tool_disk_triage(self, image_path: str, limit: int=100) -> dict:
        self._validate_file(image_path)
        from volscope.disk.ntfs import NtfsImage
        img = NtfsImage(image_path)
        files = img.list_files(limit=limit)
        return {'volume': img.summary(), 'files': files[:limit]}

    def _tool_vls_run(self, script_path: str, target: str='') -> dict:
        self._validate_file(script_path)
        from volscope.lang.orchestrator import VolScopeLangHub
        hub = VolScopeLangHub()
        hub.load_file(script_path)
        result = hub.run_target(target, parser_path=target)
        return result

    def handle_request(self, message: dict) -> dict | None:
        method = message.get('method', '')
        msg_id = message.get('id')
        if method == 'initialize':
            result = {'protocolVersion': PROTOCOL_VERSION, 'capabilities': {'tools': {}, 'resources': {}, 'prompts': {}}, 'serverInfo': SERVER_INFO}
            return self._ok(msg_id, result)
        if method == 'tools/list':
            return self._ok(msg_id, {'tools': self.list_tools()})
        if method == 'tools/call':
            params = message.get('params', {}) or {}
            name = params.get('name', '')
            args = params.get('arguments', {}) or {}
            try:
                data = self.call_tool(name, args)
                text = json.dumps(data, indent=2, ensure_ascii=False, default=str)
                return self._ok(msg_id, {'content': [{'type': 'text', 'text': text}], 'isError': False})
            except Exception as e:
                return self._ok(msg_id, {'content': [{'type': 'text', 'text': f'{type(e).__name__}: {e}'}], 'isError': True})
        if method == 'resources/list':
            return self._ok(msg_id, {'resources': self.list_resources()})
        if method == 'resources/read':
            uri = (message.get('params') or {}).get('uri', '')
            try:
                return self._ok(msg_id, {'contents': [{'uri': uri, 'mimeType': 'text/markdown', 'text': self.read_resource(uri)}]})
            except KeyError:
                return self._err(msg_id, -32002, f'Resource does not exist: {uri}')
        if method == 'prompts/list':
            return self._ok(msg_id, {'prompts': [{'name': 'investigate-ransomware', 'description': 'Ransomware response workflow: hunt_anomalies -> registry_printkey Run/RunOnce -> c2_scan -> IOCs'}, {'name': 'hunt-c2-beacon', 'description': 'C2 hunt: correlate_network -> c2_scan -> dump_process_memory -> YARA/Suricata'}]})
        if method == 'prompts/get':
            name = (message.get('params') or {}).get('name', '')
            prompts = {'investigate-ransomware': '1) hunt_anomalies 2) registry_printkey Run/RunOnce 3) c2_scan 4) dump_process_memory 5) collect IOCs + YARA/Sigma', 'hunt-c2-beacon': '1) correlate_network 2) c2_scan 3) dump_process_memory on suspicious regions 4) generate Suricata/YARA rules and propose containment'}
            if name not in prompts:
                return self._err(msg_id, -32602, f'Prompt does not exist: {name}')
            return self._ok(msg_id, {'description': prompts[name], 'messages': [{'role': 'user', 'content': {'type': 'text', 'text': prompts[name]}}]})
        if method == 'ping':
            return self._ok(msg_id, {})
        if msg_id is not None:
            return self._err(msg_id, -32601, f'Method not supported: {method}')
        return None

    @staticmethod
    def _ok(msg_id: Any, result: Any) -> dict:
        return {'jsonrpc': '2.0', 'id': msg_id, 'result': result}

    @staticmethod
    def _err(msg_id: Any, code: int, message: str) -> dict:
        return {'jsonrpc': '2.0', 'id': msg_id, 'error': {'code': code, 'message': message}}

    def serve_stdio(self) -> None:
        logger.info('VolScope MCP server running on stdio')
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                resp = self._err(None, -32700, 'Parse error')
                sys.stdout.write(json.dumps(resp) + '\n')
                sys.stdout.flush()
                continue
            resp = self.handle_request(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False, default=str) + '\n')
                sys.stdout.flush()
__all__ = ['VolScopeMCPServer']
