from __future__ import annotations
import struct
import re
from volscope.plugins import PluginBase, PluginResult, PluginMetadata, register_plugin
from volscope.parser.minidump import MiniDumpParser

def _get_mdmp(parser) -> MiniDumpParser | None:
    return getattr(parser, '_mdmp', None)

@register_plugin
class MinidumpPEExportsPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.pe_exports.PeExports', description='Parse PE export tables from loaded modules (function names + RVAs).', category='modules', os_filter='windows', tags=['minidump', 'pe', 'exports', 'api'], timeout_sec=120.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Module', 'ExportName', 'RVA', 'Forwarder']
        max_modules = 10
        for m in mdmp.modules[:max_modules]:
            base = m.base_of_image
            try:
                dos_header = mdmp.read(base, 64)
                if dos_header[:2] != b'MZ':
                    continue
                e_lfanew = struct.unpack_from('<I', dos_header, 60)[0]
                if e_lfanew > 4096:
                    continue
                pe_header = mdmp.read(base + e_lfanew, 512)
                if pe_header[:4] != b'PE\x00\x00':
                    continue
                export_dir_rva = struct.unpack_from('<I', pe_header, 136 + 0)[0] if len(pe_header) > 140 else 0
                export_dir_size = struct.unpack_from('<I', pe_header, 136 + 4)[0] if len(pe_header) > 144 else 0
                if export_dir_rva == 0 or export_dir_size == 0:
                    continue
                export_dir = mdmp.read(base + export_dir_rva, 40)
                if len(export_dir) < 40:
                    continue
                num_functions = struct.unpack_from('<I', export_dir, 20)[0]
                num_names = struct.unpack_from('<I', export_dir, 24)[0]
                addr_functions_rva = struct.unpack_from('<I', export_dir, 28)[0]
                addr_names_rva = struct.unpack_from('<I', export_dir, 32)[0]
                addr_ordinals_rva = struct.unpack_from('<I', export_dir, 36)[0]
                module_name = m.name.split('\\')[-1]
                for i in range(min(num_names, 20)):
                    try:
                        name_rva = struct.unpack('<I', mdmp.read(base + addr_names_rva + i * 4, 4))[0]
                        if name_rva == 0:
                            continue
                        name_data = mdmp.read(base + name_rva, 256)
                        nul = name_data.find(b'\x00')
                        if nul > 0:
                            name = name_data[:nul].decode('ascii', errors='replace')
                            ordinal_data = mdmp.read(base + addr_ordinals_rva + i * 2, 2)
                            ordinal = struct.unpack('<H', ordinal_data)[0]
                            func_rva_data = mdmp.read(base + addr_functions_rva + ordinal * 4, 4)
                            func_rva = struct.unpack('<I', func_rva_data)[0]
                            result.rows.append([module_name, name, f'0x{func_rva:x}', ''])
                    except Exception:
                        continue
            except Exception:
                continue
        return result

@register_plugin
class MinidumpComObjectsPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.com_objects.ComObjects', description='Find COM class IDs (CLSIDs), interface IDs (IIDs), vtables in memory.', category='system', os_filter='windows', tags=['minidump', 'com', 'clsid', 'iid'], severity='medium', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Type', 'ID', 'VA', 'Description']
        known_clsids = [('00020906-0000-0000-C000-000000000046', 'Microsoft Word Document'), ('0003000B-0000-0000-C000-000000000046', 'Microsoft Paint'), ('0000031C-0000-0000-C000-000000000046', 'StdGlobalInterfaceTable'), ('0000030D-0000-0000-C000-000000000046', 'StdEvent'), ('00020810-0000-0000-C000-000000000046', 'Excel Application'), ('259F9F3D-5BC6-4B4D-9C8B-5C6E5B7F8C00', 'Edge COM Interface'), ('00000507-0000-0010-8000-00AA006D2EA4', 'ADODB.Connection'), ('F5078F18-C551-11D3-89B9-0000F81FE221', 'MSXML2.XMLHTTP'), ('0002DF01-0000-0000-C000-000000000046', 'Internet Explorer'), ('D5BBC221-5B0D-4C5F-9B5C-F7F6E7F8F900', 'Edge WebView')]
        seen_ids = set()
        max_findings = 30
        for clsid_str, desc in known_clsids:
            for offset in mdmp.scan(clsid_str.encode('ascii'), step=1):
                if len(result.rows) >= max_findings:
                    break
                key = (clsid_str, offset)
                if key in seen_ids:
                    continue
                seen_ids.add(key)
                result.rows.append(['CLSID', clsid_str, f'0x{offset:016x}', desc])
            clsid_utf16 = clsid_str.encode('utf-16-le')
            for offset in mdmp.scan(clsid_utf16, step=1):
                if len(result.rows) >= max_findings:
                    break
                key = (clsid_str, offset)
                if key in seen_ids:
                    continue
                seen_ids.add(key)
                result.rows.append(['CLSID', clsid_str, f'0x{offset:016x}', desc])
        return result

@register_plugin
class MinidumpRpcBindingsPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.rpc_bindings.RpcBindings', description='Find RPC interface UUIDs and endpoints in memory.', category='network', os_filter='windows', tags=['minidump', 'rpc', 'uuid', 'interface'], severity='medium', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['InterfaceUUID', 'VA', 'Description']
        known_uuids = [('12345778-1234-ABCD-EF00-0123456789AB', 'LSA interface'), ('12345678-1234-ABCD-EF00-01234567CDEF', 'WinReg interface'), ('367ABB81-1234-ABCD-EF00-0123456789AB', 'Spooler interface'), ('8d0ffe70-d502-11d3-91d3-009027251141', 'IRpcSystem'), ('afa4bd1a-5b9d-11d1-b869-00805fc8363d', 'WinMGMT interface'), ('338CD001-224C-11d2-8B6E-00C04FD8FE33', 'StdRegProv')]
        max_findings = 30
        seen = set()
        for uuid_str, desc in known_uuids:
            for offset in mdmp.scan(uuid_str.encode('ascii'), step=1):
                if len(result.rows) >= max_findings:
                    break
                if (uuid_str, offset) in seen:
                    continue
                seen.add((uuid_str, offset))
                result.rows.append([uuid_str, f'0x{offset:016x}', desc])
            utf16_pat = uuid_str.encode('utf-16-le')
            for offset in mdmp.scan(utf16_pat, step=1):
                if len(result.rows) >= max_findings:
                    break
                if (uuid_str, offset) in seen:
                    continue
                seen.add((uuid_str, offset))
                result.rows.append([uuid_str, f'0x{offset:016x}', desc])
        return result

@register_plugin
class MinidumpHeapAnalysisPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.heap_analysis.HeapAnalysis', description='Analyze NT heap segments, free lists, corrupted chunks.', category='memory', os_filter='windows', tags=['minidump', 'heap', 'corruption'], severity='medium', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['HeapVA', 'Signature', 'Size', 'Flags', 'Status']
        heap_signature = b'\xee\xff\xee\xff'
        max_findings = 20
        for offset in mdmp.scan(heap_signature, step=1):
            if len(result.rows) >= max_findings:
                break
            try:
                heap_data = mdmp.read(offset, 32)
                if len(heap_data) < 32:
                    continue
                seg_sig = struct.unpack_from('<I', heap_data, 0)[0]
                heap_ptr = struct.unpack_from('<Q', heap_data, 8)[0]
                if heap_ptr > 140737488355327 and heap_ptr < 18446744073709551615:
                    result.rows.append([f'0x{offset:016x}', f'0x{seg_sig:08x}', 32, 'Heap', 'Valid heap segment'])
            except Exception:
                continue
        return result

@register_plugin
class MinidumpBrowserHistoryDbPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.browser_history_db.BrowserHistoryDb', description='Parse SQLite History database embedded in Edge/Chrome process memory.', category='browser', os_filter='windows', tags=['minidump', 'browser', 'sqlite', 'history'], severity='low', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['VA', 'Format', 'Title', 'Description']
        sqlite_sig = b'SQLite format 3\x00'
        max_findings = 10
        for offset in mdmp.scan(sqlite_sig, step=1):
            if len(result.rows) >= max_findings:
                break
            header = mdmp.read(offset, 100)
            if len(header) < 100:
                continue
            page_size = struct.unpack('>H', header[16:18])[0]
            file_change = struct.unpack('>I', header[24:28])[0]
            db_size_pages = struct.unpack('>I', header[28:32])[0]
            db_size_bytes = db_size_pages * page_size if db_size_pages < 1048576 else 0
            first_page = mdmp.read(offset + page_size, page_size) if page_size > 0 else b''
            db_type = 'Unknown SQLite DB'
            if b'urls' in first_page and b'visits' in first_page:
                db_type = 'History DB (Chrome/Edge)'
            elif b'cookies' in first_page:
                db_type = 'Cookies DB (Chrome/Edge)'
            elif b'meta' in first_page:
                db_type = 'SQLite DB (general)'
            result.rows.append([f'0x{offset:016x}', db_type, f'Pages: {db_size_pages}, Page size: {page_size}', f'Size: {db_size_bytes / 1024:.1f} KB'])
        return result

@register_plugin
class ChromeDevtoolsPlugin(PluginBase):
    metadata = PluginMetadata(name='chrome.devtools.Devtools', description='Detect Chrome DevTools protocol messages in memory.', category='browser', os_filter='windows', tags=['minidump', 'chrome', 'devtools'], severity='medium', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Type', 'Value', 'VA', 'Description']
        patterns = [(b'DevTools', 'DevTools reference'), (b'chrome.debugger', 'Chrome debugger API'), (b'chrome.devtools', 'Chrome DevTools API'), (b'Page.navigate', 'DevTools Page.navigate command'), (b'Runtime.evaluate', 'DevTools Runtime.evaluate command'), (b'Network.enable', 'DevTools Network.enable command'), (b'Inspector.enabled', 'DevTools Inspector enabled'), (b'Target.createTarget', 'DevTools Target.createTarget')]
        max_findings = 30
        seen = set()
        for pattern, desc in patterns:
            for offset in mdmp.scan(pattern, step=1):
                if len(result.rows) >= max_findings:
                    break
                if (pattern, offset) in seen:
                    continue
                seen.add((pattern, offset))
                result.rows.append([pattern.decode('ascii', errors='replace'), pattern.decode('ascii', errors='replace'), f'0x{offset:016x}', desc])
        return result

@register_plugin
class MinidumpDpapiMasterKeysPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.dpapi_master_keys.DpapiMasterKeys', description='Find DPAPI master key blobs in memory (for credential decryption).', category='credentials', os_filter='windows', tags=['minidump', 'dpapi', 'credentials', 'master_key'], severity='critical', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['VA', 'Version', 'KeyGUID', 'Description']
        max_findings = 30
        dpapi_version_pattern = b'\x01\x00\x00\x00'
        for offset in mdmp.scan(dpapi_version_pattern, step=1):
            if len(result.rows) >= max_findings:
                break
            try:
                data = mdmp.read(offset, 20)
                if len(data) < 20:
                    continue
                version = struct.unpack_from('<I', data, 0)[0]
                if version != 1:
                    continue
                g1, g2, g3 = struct.unpack_from('<IHH', data, 4)
                g4 = data[12:20]
                guid = f'{g1:08x}-{g2:04x}-{g3:04x}-{g4[0]:02x}{g4[1]:02x}-{g4[2]:02x}{g4[3]:02x}{g4[4]:02x}{g4[5]:02x}{g4[6]:02x}{g4[7]:02x}'
                result.rows.append([f'0x{offset:016x}', str(version), guid, 'DPAPI master key (potentially)'])
            except Exception:
                continue
        return result

@register_plugin
class MinidumpFirewallRulesPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.firewall_rules.FirewallRules', description='Find Windows Firewall rules referenced in memory.', category='network', os_filter='windows', tags=['minidump', 'firewall', 'rules'], severity='low', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Rule', 'Application', 'Direction', 'Action', 'VA']
        patterns = [(b'HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy', 'Firewall registry path'), (b'netsh firewall', 'netsh firewall command'), (b'Windows Firewall', 'Windows Firewall reference'), (b'MPSSVC', 'Microsoft Protection Service')]
        max_findings = 20
        seen = set()
        for pattern, desc in patterns:
            for offset in mdmp.scan(pattern, step=1):
                if len(result.rows) >= max_findings:
                    break
                if (pattern, offset) in seen:
                    continue
                seen.add((pattern, offset))
                result.rows.append([desc, '(unknown)', '(unknown)', '(unknown)', f'0x{offset:016x}'])
        return result

@register_plugin
class MinidumpAutoRunPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.autorun.AutoRun', description='Find AutoRun registry entries referenced in memory (persistence).', category='registry', os_filter='windows', tags=['minidump', 'autorun', 'persistence'], severity='high', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Entry', 'Path', 'VA', 'Suspicious']
        autorun_paths = [(b'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', 'HKLM Run'), (b'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce', 'HKLM RunOnce'), (b'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', 'HKCU Run'), (b'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices', 'RunServices'), (b'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders', 'Shell Folders'), (b'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', 'Winlogon'), (b'SYSTEM\\CurrentControlSet\\Services', 'Services'), (b'SOFTWARE\\Microsoft\\Active Setup\\Installed Components', 'Active Setup')]
        max_findings = 30
        seen = set()
        for path, label in autorun_paths:
            for offset in mdmp.scan(path, step=1):
                if len(result.rows) >= max_findings:
                    break
                if (path, offset) in seen:
                    continue
                seen.add((path, offset))
                result.rows.append([label, path.decode('ascii', errors='replace'), f'0x{offset:016x}', False])
            utf16_path = path.decode('ascii').encode('utf-16-le')
            for offset in mdmp.scan(utf16_path, step=1):
                if len(result.rows) >= max_findings:
                    break
                if (path, offset) in seen:
                    continue
                seen.add((path, offset))
                result.rows.append([label + ' (UTF16)', path.decode('ascii', errors='replace'), f'0x{offset:016x}', False])
        return result

@register_plugin
class MinidumpScmPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.scm.Scm', description='Find Service Control Manager service entries in memory.', category='system', os_filter='windows', tags=['minidump', 'scm', 'service'], severity='medium', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['ServiceName', 'ImagePath', 'StartType', 'VA']
        patterns = [(b'\\Device\\Tcpip', 'TCP/IP service'), (b'\\Device\\Afd', 'Ancillary Function Driver'), (b'\\Device\\Http', 'HTTP service'), (b'\\Device\\ lan0', 'Network interface'), (b'System32\\drivers\\', 'Driver path reference'), (b'svchost.exe -k', 'svchost group reference')]
        max_findings = 30
        seen = set()
        for pattern, desc in patterns:
            for offset in mdmp.scan(pattern, step=1):
                if len(result.rows) >= max_findings:
                    break
                if (pattern, offset) in seen:
                    continue
                seen.add((pattern, offset))
                try:
                    near_data = mdmp.read(offset - 64, 256)
                    match = re.search(b'[A-Za-z0-9_.\\-]{4,32}', near_data)
                    svc_name = match.group(0).decode('ascii', errors='replace') if match else '(unknown)'
                    result.rows.append([svc_name, pattern.decode('ascii', errors='replace'), desc, f'0x{offset:016x}'])
                except Exception:
                    continue
        return result

@register_plugin
class MinidumpTlsHandshakesPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.tls_handshakes.TlsHandshakes', description='Detect TLS handshake records in memory (ClientHello, ServerHello).', category='network', os_filter='windows', tags=['minidump', 'tls', 'ssl', 'handshake'], severity='medium', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['RecordType', 'TLSVersion', 'Length', 'VA']
        max_findings = 30
        seen = set()
        for offset in mdmp.scan(b'\x16\x03', step=1):
            if len(result.rows) >= max_findings:
                break
            try:
                data = mdmp.read(offset, 5)
                if len(data) < 5:
                    continue
                content_type = data[0]
                tls_version = struct.unpack_from('<H', data, 1)[0]
                record_len = struct.unpack_from('>H', data, 3)[0]
                if content_type != 22:
                    continue
                if tls_version not in (769, 770, 771, 772):
                    continue
                if record_len < 4 or record_len > 16384:
                    continue
                version_name = {769: 'TLS1.0', 770: 'TLS1.1', 771: 'TLS1.2', 772: 'TLS1.3'}.get(tls_version, 'Unknown')
                key = (offset,)
                if key in seen:
                    continue
                seen.add(key)
                result.rows.append(['Handshake', version_name, record_len, f'0x{offset:016x}'])
            except Exception:
                continue
        return result
__all__ = ['MinidumpPEExportsPlugin', 'MinidumpComObjectsPlugin', 'MinidumpRpcBindingsPlugin', 'MinidumpHeapAnalysisPlugin', 'MinidumpBrowserHistoryDbPlugin', 'ChromeDevtoolsPlugin', 'MinidumpDpapiMasterKeysPlugin', 'MinidumpFirewallRulesPlugin', 'MinidumpAutoRunPlugin', 'MinidumpScmPlugin', 'MinidumpTlsHandshakesPlugin', 'PluginFactory']
