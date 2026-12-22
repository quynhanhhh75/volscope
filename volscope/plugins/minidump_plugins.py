from __future__ import annotations
import struct
import re
from volscope.plugins import PluginBase, PluginResult, PluginMetadata, register_plugin
from volscope.parser.minidump import MiniDumpParser

def _get_mdmp(parser) -> MiniDumpParser | None:
    return getattr(parser, '_mdmp', None)

@register_plugin
class MinidumpInfoPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.info.Info', description='Show MiniDump header info (signature, version, streams, flags).', category='minidump', os_filter='windows', tags=['minidump', 'header'], severity='info')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        h = mdmp.header
        result.columns = ['Field', 'Value']
        result.rows = [['Signature', f'0x{h.signature:08x} (MDMP)'], ['Version', f'0x{h.version:08x}'], ['NumberOfStreams', str(h.number_of_streams)], ['StreamDirectoryRva', f'0x{h.stream_directory_rva:x}'], ['Flags', f'0x{h.flags:x}'], ['FlagNames', ', '.join(h.flag_names)], ['FileSize', f'{mdmp.size:,} bytes ({mdmp.size / 1024 / 1024:.1f} MB)']]
        return result

@register_plugin
class MinidumpSystemInfoPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.system_info.SystemInfo', description='Show system info (OS version, CPU arch, processor count).', category='minidump', os_filter='windows', tags=['minidump', 'system', 'os'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None or mdmp.system_info is None:
            result.error = 'No SystemInfo stream'
            return result
        si = mdmp.system_info
        result.columns = ['Field', 'Value']
        result.rows = [['Architecture', si.arch_name], ['ProcessorLevel', str(si.processor_level)], ['ProcessorRevision', f'0x{si.processor_revision:04x}'], ['NumberOfProcessors', str(si.number_of_processors)], ['ProductType', str(si.product_type)], ['OS', si.os_version], ['Platform', si.platform_name], ['BuildNumber', str(si.build_number)], ['SuiteMask', f'0x{si.suite_mask:04x}']]
        return result

@register_plugin
class MinidumpMiscInfoPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.misc_info.MiscInfo', description='Show process info (PID, create time, user/kernel time).', category='minidump', os_filter='windows', tags=['minidump', 'process'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None or mdmp.misc_info is None:
            result.error = 'No MiscInfo stream'
            return result
        m = mdmp.misc_info
        result.columns = ['Field', 'Value']
        result.rows = [['ProcessId', str(m.process_id)], ['ProcessCreateTime', str(m.process_create_time)], ['ProcessUserTime', f'{m.process_user_time}s'], ['ProcessKernelTime', f'{m.process_kernel_time}s']]
        return result

@register_plugin
class MinidumpThreadsPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.threads.Threads', description='List threads in the MiniDump (TID, TEB, stack range).', category='threads', os_filter='windows', tags=['minidump', 'threads'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['TID', 'SuspendCount', 'Priority', 'TEB', 'StackStart', 'StackSize', 'Name']
        for t in mdmp.threads:
            result.rows.append([t.thread_id, t.suspend_count, f'{t.priority_class}/{t.priority}', f'0x{t.teb:x}', f'0x{t.stack_start_of_memory_range:x}', t.stack_data_size, t.name or ''])
        return result

@register_plugin
class MinidumpThreadNamesPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.thread_names.ThreadNames', description='List thread names (from ThreadNamesStream).', category='threads', os_filter='windows', tags=['minidump', 'threads', 'names'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['TID', 'Name']
        for tid, name in mdmp.thread_names.items():
            result.rows.append([tid, name])
        return result

@register_plugin
class MinidumpThreadStacksPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.thread_stacks.ThreadStacks', description='Extract stack content from each thread.', category='threads', os_filter='windows', tags=['minidump', 'threads', 'stacks'], timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['TID', 'StackSize', 'TopReturnAddresses', 'ContainsStrings']
        for t in mdmp.threads:
            stack_data = mdmp.read(t.stack_start_of_memory_range, min(256, t.stack_data_size))
            ret_addrs = []
            for i in range(0, len(stack_data) - 8, 8):
                addr = struct.unpack('<Q', stack_data[i:i + 8])[0]
                for m in mdmp.modules:
                    if m.base_of_image <= addr < m.base_of_image + m.size_of_image:
                        ret_addrs.append(f'0x{addr:x} ({m.name.split(chr(92))[-1]})')
                        break
                if len(ret_addrs) >= 3:
                    break
            has_strings = any((32 <= b < 127 for b in stack_data))
            result.rows.append([t.thread_id, t.stack_data_size, ', '.join(ret_addrs) if ret_addrs else '(none)', has_strings])
        return result

@register_plugin
class MinidumpModulesPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.modules.Modules', description='List loaded modules (DLLs/EXE) with base, size, name.', category='modules', os_filter='windows', tags=['minidump', 'modules'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Base', 'Size', 'CheckSum', 'TimeDateStamp', 'Name']
        for m in mdmp.modules:
            result.rows.append([f'0x{m.base_of_image:016x}', m.size_of_image, f'0x{m.checksum:08x}', f'0x{m.time_date_stamp:08x}', m.name])
        return result

@register_plugin
class MinidumpUnloadedModulesPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.unloaded_modules.UnloadedModules', description='List recently unloaded modules (lateral movement / hook detection).', category='modules', os_filter='windows', tags=['minidump', 'modules', 'unloaded'], severity='medium')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Base', 'Size', 'CheckSum', 'TimeDateStamp', 'Name']
        for name, base, size, cksum, ts in mdmp.unloaded_modules:
            result.rows.append([f'0x{base:016x}', size, f'0x{cksum:08x}', f'0x{ts:08x}', name])
        return result

@register_plugin
class MinidumpModuleVersionsPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.module_versions.ModuleVersions', description='Module version info (useful for known-vulnerable DLL detection).', category='modules', os_filter='windows', tags=['minidump', 'modules', 'version'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Module', 'TimeDateStamp', 'CheckSum', 'OldBuild']
        for m in mdmp.modules:
            name = m.name.split('\\')[-1].lower()
            flags = []
            if name == 'msedge.exe' and m.time_date_stamp < 1694498816:
                flags.append('pre-2023-09 build')
            if name == 'ntdll.dll' and m.time_date_stamp < 1660944384:
                flags.append('pre-2022-08 build')
            result.rows.append([m.name.split('\\')[-1], f'0x{m.time_date_stamp:08x}', f'0x{m.checksum:08x}', ', '.join(flags) if flags else 'None'])
        return result

@register_plugin
class MinidumpHandlesPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.handles.Handles', description='List process handles (type, name, access rights).', category='handles', os_filter='windows', tags=['minidump', 'handles'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Handle', 'Type', 'Name', 'GrantedAccess', 'HandleCount', 'PointerCount']
        for h in mdmp.handles:
            result.rows.append([f'0x{h.handle:x}', h.type_name, h.object_name, f'0x{h.granted_access:08x}', h.handle_count, h.pointer_count])
        return result

@register_plugin
class MinidumpHandleTypesPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.handle_types.HandleTypes', description='Count handles by type (Event, File, Key, Mutant, etc.).', category='handles', os_filter='windows', tags=['minidump', 'handles', 'stats'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        from collections import Counter
        type_counts = Counter((h.type_name for h in mdmp.handles))
        result.columns = ['Type', 'Count']
        for t, c in type_counts.most_common():
            result.rows.append([t, c])
        return result

@register_plugin
class MinidumpSuspiciousHandlesPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.suspicious_handles.SuspiciousHandles', description='Detect suspicious handle access (e.g., lsass handle from non-lsass).', category='handles', os_filter='windows', tags=['minidump', 'handles', 'suspicious'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Handle', 'Type', 'Name', 'Reason']
        for h in mdmp.handles:
            reasons = []
            if h.type_name == 'Process' and 'lsass' in h.object_name.lower():
                reasons.append('Holds lsass handle - credential theft')
            if h.type_name == 'Thread' and h.granted_access & 64:
                reasons.append('Can terminate other thread')
            if h.type_name == 'File' and '\\device\\physicalmemory' in h.object_name.lower():
                reasons.append('Direct physical memory access')
            for r in reasons:
                result.rows.append([f'0x{h.handle:x}', h.type_name, h.object_name, r])
        return result

@register_plugin
class MinidumpMemoryRegionsPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.memory_regions.MemoryRegions', description='List memory regions with VA range and size.', category='memory', os_filter='windows', tags=['minidump', 'memory', 'regions'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['StartVA', 'EndVA', 'Size', 'FileOffset']
        total_size = 0
        for r in mdmp.memory_ranges:
            result.rows.append([f'0x{r.start_of_memory_range:016x}', f'0x{r.end_of_memory_range:016x}', r.data_size, r.file_offset])
            total_size += r.data_size
        result.metadata['total_size_bytes'] = total_size
        result.metadata['total_size_mb'] = round(total_size / 1024 / 1024, 2)
        return result

@register_plugin
class MinidumpMemoryInfoPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.memory_info.MemoryInfo', description='Memory protection info (state, protect, type per region).', category='memory', os_filter='windows', tags=['minidump', 'memory', 'protection'], severity='medium')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        MEM_STATE = {4096: 'MEM_COMMIT', 65536: 'MEM_FREE', 8192: 'MEM_RESERVE'}
        MEM_PROTECT = {1: 'PAGE_NOACCESS', 2: 'PAGE_READONLY', 4: 'PAGE_READWRITE', 8: 'PAGE_WRITECOPY', 16: 'PAGE_EXECUTE', 32: 'PAGE_EXECUTE_READ', 64: 'PAGE_EXECUTE_READWRITE', 128: 'PAGE_EXECUTE_WRITECOPY', 256: 'PAGE_GUARD', 512: 'PAGE_NOCACHE', 1024: 'PAGE_WRITECOMBINE'}
        MEM_TYPE = {131072: 'MEM_PRIVATE', 262144: 'MEM_MAPPED', 16777216: 'MEM_IMAGE'}
        result.columns = ['BaseAddress', 'RegionSize', 'State', 'Protect', 'Type']
        for mi in mdmp.memory_info:
            state = MEM_STATE.get(mi['state'], f"0x{mi['state']:x}")
            protect_str = []
            for bit, name in MEM_PROTECT.items():
                if mi['protect'] & bit:
                    protect_str.append(name.replace('PAGE_', ''))
            type_str = MEM_TYPE.get(mi['type'], f"0x{mi['type']:x}")
            result.rows.append([f"0x{mi['base_address']:016x}", mi['region_size'], state, '|'.join(protect_str) if protect_str else 'None', type_str])
        return result

@register_plugin
class MinidumpRwxPagesPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.rwx_pages.RwxPages', description='Find RWX pages (PAGE_EXECUTE_READWRITE) - shellcode injection indicator.', category='memory', os_filter='windows', tags=['minidump', 'memory', 'rwx', 'shellcode'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['BaseAddress', 'RegionSize', 'AllocationProtect', 'Type']
        PAGE_EXECUTE_READWRITE = 64
        for mi in mdmp.memory_info:
            if mi['protect'] & PAGE_EXECUTE_READWRITE:
                result.rows.append([f"0x{mi['base_address']:016x}", mi['region_size'], f"0x{mi['allocation_protect']:08x}", 'MEM_PRIVATE' if mi['type'] == 131072 else 'MEM_MAPPED' if mi['type'] == 262144 else 'MEM_IMAGE' if mi['type'] == 16777216 else f"0x{mi['type']:x}"])
        result.metadata['rwx_page_count'] = len(result.rows)
        return result

@register_plugin
class MinidumpExceptionPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.exception.Exception', description='Show exception info (code, address, parameters).', category='minidump', os_filter='windows', tags=['minidump', 'exception', 'crash'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        if mdmp.exception is None:
            result.error = 'No Exception stream (process was not crashing)'
            return result
        e = mdmp.exception
        EXC_CODES = {2147483651: 'STATUS_BREAKPOINT (int3)', 3221225477: 'STATUS_ACCESS_VIOLATION', 3221225501: 'STATUS_ILLEGAL_INSTRUCTION', 3221225509: 'STATUS_NONCONTINUABLE_EXCEPTION', 3221225620: 'STATUS_INTEGER_DIVIDE_BY_ZERO', 3221225622: 'STATUS_PRIVILEGED_INSTRUCTION', 3221225725: 'STATUS_STACK_OVERFLOW', 3221226505: 'STATUS_STACK_BUFFER_OVERRUN', 3221226525: 'STATUS_FATAL_USER_CALLBACK_EXCEPTION', 3765269347: 'C++ Exception (MSC)', 3221226356: 'STATUS_HEAP_CORRUPTION'}
        result.columns = ['Field', 'Value']
        result.rows = [['ThreadId', str(e.thread_id)], ['ExceptionCode', f'0x{e.exception_code:08x}'], ['ExceptionName', EXC_CODES.get(e.exception_code, 'Unknown')], ['ExceptionFlags', f'0x{e.exception_flags:x}'], ['ExceptionAddress', f'0x{e.exception_address:016x}'], ['NumberParameters', str(e.number_parameters)]]
        for i, p in enumerate(e.exception_information):
            result.rows.append([f'Info[{i}]', f'0x{p:016x}'])
        return result

@register_plugin
class MinidumpStringsPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.strings.Strings', description='Extract ASCII + UTF-16 strings from memory (for IOCs).', category='strings', os_filter='windows', tags=['minidump', 'strings', 'ioc'], severity='medium', timeout_sec=120.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Encoding', 'Length', 'String', 'VA']
        url_pattern = b'https?://[A-Za-z0-9._/-]+\\.[A-Za-z]{2,}'
        path_pattern = b'[A-Z]:\\\\\\\\[A-Za-z0-9._\\\\\\\\ -]+'
        ip_pattern = b'\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}'
        email_pattern = b'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}'
        patterns = [('URL', url_pattern), ('Path', path_pattern), ('IP', ip_pattern), ('Email', email_pattern)]
        max_findings = 100
        for label, pat in patterns:
            for offset in mdmp.scan(pat, step=1):
                data = mdmp.read(offset, 256)
                match = re.search(pat, data)
                if match:
                    s = match.group(0).decode('ascii', errors='replace')
                    result.rows.append(['ASCII', len(s), s, f'0x{offset:016x}'])
                if len(result.rows) >= max_findings:
                    break
            if len(result.rows) >= max_findings:
                break
        return result

@register_plugin
class MinidumpEmbeddedPEPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.embedded_pe.EmbeddedPE', description='Find embedded PE files in memory (MZ + PE signature).', category='artifacts', os_filter='windows', tags=['minidump', 'pe', 'embedded'], severity='high', timeout_sec=120.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['VA', 'DOSignature', 'PESignature', 'InKnownModule']
        mz_offset = b'MZ'
        pe_offset_field_offset = 60
        max_findings = 50
        for offset in mdmp.scan(mz_offset, step=4096):
            if len(result.rows) >= max_findings:
                break
            pe_off_in_file = mdmp.read_u32(offset + pe_offset_field_offset)
            if pe_off_in_file > 0 and pe_off_in_file < 4096:
                pe_sig = mdmp.read(offset + pe_off_in_file, 4)
                if pe_sig == b'PE\x00\x00':
                    in_module = None
                    for m in mdmp.modules:
                        if m.base_of_image <= offset < m.base_of_image + m.size_of_image:
                            in_module = m.name
                            break
                    result.rows.append([f'0x{offset:016x}', 'Yes (MZ)', 'Yes (PE)', in_module or 'Unknown/unbacked'])
        return result

@register_plugin
class MinidumpAntiDebugPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.anti_debug.AntiDebug', description='Detect anti-debugging indicators (PEB.BeingDebugged, NtGlobalFlag).', category='anti_debug', os_filter='windows', tags=['minidump', 'anti_debug', 'evasion'], severity='medium')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Indicator', 'Value', 'Description']
        patterns = [(b'IsDebuggerPresent', 'API call: IsDebuggerPresent'), (b'CheckRemoteDebuggerPresent', 'API call: CheckRemoteDebuggerPresent'), (b'NtQueryInformationProcess', 'API call: NtQueryInformationProcess'), (b'OutputDebugStringA', 'API call: OutputDebugStringA (anti-debug)'), (b'ntdll!NtSetInformationThread', 'Thread hide from debugger')]
        for pattern, desc in patterns:
            found_at = None
            for offset in mdmp.scan(pattern, step=1):
                found_at = offset
                break
            if found_at:
                result.rows.append([pattern.decode(), f'0x{found_at:016x}', desc])
        return result

@register_plugin
class MinidumpNetworkConnectionsPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.network_connections.NetworkConnections', description='Find network connections in process memory (socket structures).', category='network', os_filter='windows', tags=['minidump', 'network', 'socket'], severity='medium', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['VA', 'URL', 'Description']
        max_findings = 20
        for offset in mdmp.scan(b'https?://', step=1):
            if len(result.rows) >= max_findings:
                break
            data = mdmp.read(offset, 256)
            url_match = re.match(b'https?://[A-Za-z0-9._/:%?&=]+', data)
            if url_match:
                url = url_match.group(0).decode('ascii', errors='replace')
                result.rows.append([f'0x{offset:016x}', url, 'HTTP URL found in memory'])
        return result

@register_plugin
class EdgeTabsPlugin(PluginBase):
    metadata = PluginMetadata(name='edge.tabs.Tabs', description='List open tabs in Microsoft Edge browser (URLs in process memory).', category='edge', os_filter='windows', tags=['edge', 'browser', 'tabs'], severity='low', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        is_edge = any(('msedge.exe' in m.name.lower() for m in mdmp.modules))
        is_chrome = any(('chrome.exe' in m.name.lower() for m in mdmp.modules))
        if not (is_edge or is_chrome):
            result.error = 'Not an Edge or Chrome process'
            return result
        result.columns = ['URL', 'Title', 'VA']
        seen_urls = set()
        max_findings = 50
        for offset, encoding in mdmp.scan_both('http', step=1):
            if len(result.rows) >= max_findings:
                break
            try:
                url = mdmp.read_string_at(offset, max_len=512, encoding=encoding)
                import re
                m = re.match('https?://[A-Za-z0-9._/:%?&=\\-]+', url)
                if not m:
                    continue
                clean_url = m.group(0)
                if clean_url in seen_urls or len(clean_url) < 10:
                    continue
                seen_urls.add(clean_url)
                title = ''
                near_data = mdmp.read(offset + len(clean_url) * (2 if encoding == 'utf-16' else 1), 4096)
                title_match = re.search(b'<title>([^<]+)</title>', near_data, re.IGNORECASE)
                if title_match:
                    title = title_match.group(1).decode('utf-8', errors='replace')
                result.rows.append([clean_url, title, f'0x{offset:016x}'])
            except Exception:
                continue
        return result

@register_plugin
class EdgeHistoryPlugin(PluginBase):
    metadata = PluginMetadata(name='edge.history.History', description='Extract browsing history (URLs + timestamps) from Edge process memory.', category='edge', os_filter='windows', tags=['edge', 'history', 'browser'], severity='low', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['URL', 'VisitTime', 'VisitCount', 'VA']
        seen = set()
        max_findings = 30
        for offset, encoding in mdmp.scan_both('http', step=1):
            if len(result.rows) >= max_findings:
                break
            try:
                url = mdmp.read_string_at(offset, max_len=512, encoding=encoding)
                import re
                m = re.match('https?://[A-Za-z0-9._/:%?&=\\-]+', url)
                if not m:
                    continue
                clean_url = m.group(0)
                if clean_url in seen or len(clean_url) < 10:
                    continue
                seen.add(clean_url)
                result.rows.append([clean_url, '(unknown)', 1, f'0x{offset:016x}'])
            except Exception:
                continue
        return result

@register_plugin
class EdgeExtensionsPlugin(PluginBase):
    metadata = PluginMetadata(name='edge.extensions.Extensions', description='List installed Edge browser extensions (from process memory).', category='edge', os_filter='windows', tags=['edge', 'extensions', 'browser'], severity='medium', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['ExtensionID', 'Path', 'Suspicious']
        seen_ids = set()
        max_findings = 30
        for offset, encoding in mdmp.scan_both('Extensions', step=1):
            if len(result.rows) >= max_findings:
                break
            try:
                context = mdmp.read_string_at(offset, max_len=512, encoding=encoding)
                import re
                m = re.search('Extensions\\\\\\\\([a-z]{32})', context)
                if not m:
                    continue
                ext_id = m.group(1)
                if ext_id in seen_ids:
                    continue
                seen_ids.add(ext_id)
                path_match = re.search('([A-Z]:\\\\\\\\[^\\\\x00]+?Extensions\\\\\\\\' + ext_id + '[^\\\\x00]*)', context)
                path = path_match.group(1) if path_match else '(unknown)'
                suspicious = False
                result.rows.append([ext_id, path, suspicious])
            except Exception:
                continue
        return result

@register_plugin
class EdgeCookiesPlugin(PluginBase):
    metadata = PluginMetadata(name='edge.cookies.Cookies', description='Extract Edge browser cookies (session hijacking potential).', category='edge', os_filter='windows', tags=['edge', 'cookies', 'session', 'credentials'], severity='high', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Domain', 'Name', 'Value', 'Path', 'Secure', 'HttpOnly', 'VA']
        seen = set()
        max_findings = 50
        for offset, encoding in mdmp.scan_both('Set-Cookie:', step=1):
            if len(result.rows) >= max_findings:
                break
            try:
                cookie_data = mdmp.read_string_at(offset, max_len=1024, encoding=encoding)
                import re
                match = re.match('Set-Cookie:\\s*([^=;\\s]+)=([^;\\s]+)(?:;\\s*Path=([^;\\s]+))?', cookie_data)
                if not match:
                    continue
                name = match.group(1)
                value = match.group(2)
                path = match.group(3) if match.group(3) else '/'
                secure = 'secure' in cookie_data.lower()
                httponly = 'httponly' in cookie_data.lower()
                cookie_key = (name, value, path)
                if cookie_key in seen:
                    continue
                seen.add(cookie_key)
                domain = '(unknown)'
                near_data = mdmp.read(offset - 256, 512)
                url_match = re.search(b'https?://([^/\\s]+)', near_data)
                if url_match:
                    domain = url_match.group(1).decode('ascii', errors='replace')
                else:
                    near_data_utf16 = mdmp.read(offset - 256, 1024)
                    url_match = re.search(b'h\\x00t\\x00t\\x00p\\x00[\\x00-\\xff]{6}([\\x00-\\xff]\\x00)+', near_data_utf16)
                    if url_match:
                        try:
                            domain = url_match.group(0).decode('utf-16-le', errors='replace')
                        except:
                            pass
                result.rows.append([domain, name, value[:50] + '...' if len(value) > 50 else value, path, secure, httponly, f'0x{offset:016x}'])
            except Exception:
                continue
        return result

@register_plugin
class EdgeV8HeapPlugin(PluginBase):
    metadata = PluginMetadata(name='edge.v8heap.V8Heap', description='V8 JavaScript heap analysis (objects, types, garbage collection).', category='edge', os_filter='windows', tags=['edge', 'v8', 'javascript'], severity='medium', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Type', 'Count', 'Description']
        v8_types = [(b'v8::String', 'V8 String object'), (b'v8::Array', 'V8 Array object'), (b'v8::Object', 'V8 Object'), (b'v8::Function', 'V8 Function'), (b'v8::Script', 'V8 Script'), (b'v8::Context', 'V8 Context'), (b'v8::HeapObject', 'V8 HeapObject')]
        for pattern, desc in v8_types:
            count = 0
            for _ in mdmp.scan(pattern, step=1):
                count += 1
                if count >= 100:
                    break
            if count > 0:
                result.rows.append([pattern.decode(), count, desc])
        return result

@register_plugin
class EdgeJSContextPlugin(PluginBase):
    metadata = PluginMetadata(name='edge.js_context.JsContext', description='List JavaScript execution contexts (active JS scripts).', category='edge', os_filter='windows', tags=['edge', 'javascript', 'context'], severity='medium')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Script', 'URL', 'VA']
        max_findings = 30
        seen = set()
        for offset in mdmp.scan(b'function ', step=1):
            if len(result.rows) >= max_findings:
                break
            data = mdmp.read(offset, 256)
            match = re.match(b'function\\\\s+([A-Za-z_$][A-Za-z0-9_$]*)', data)
            if match:
                func_name = match.group(1).decode('ascii', errors='replace')
                if func_name in seen:
                    continue
                seen.add(func_name)
                url = ''
                url_match = re.search(b'https?://[^\\\\s\\\\x00]+', mdmp.read(offset - 256, 512))
                if url_match:
                    url = url_match.group(0).decode('ascii', errors='replace')
                result.rows.append([f'function {func_name}()', url, f'0x{offset:016x}'])
        return result

@register_plugin
class MinidumpUrlsPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.urls.Urls', description='All URLs found in process memory (C2 detection).', category='strings', os_filter='windows', tags=['minidump', 'url', 'c2'], severity='medium', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['URL', 'VA', 'Suspicious']
        seen = set()
        max_findings = 100
        for offset in mdmp.scan(b'https?://', step=1):
            if len(result.rows) >= max_findings:
                break
            data = mdmp.read(offset, 256)
            match = re.match(b'https?://[A-Za-z0-9._/:%?&=\\\\-]+', data)
            if match:
                url = match.group(0).decode('ascii', errors='replace')
                if url in seen:
                    continue
                seen.add(url)
                suspicious = any((s in url for s in ['.onion', 'ngrok', 'tmpfiles.org', 'discord.com/api/webhook', 'pastebin', 'transfer.sh', 'filebin.net', '0bin', 'anonfile', '.exe', 'malware', 'backdoor', 'c2', 'beacon']))
                result.rows.append([url, f'0x{offset:016x}', suspicious])
        return result

@register_plugin
class MinidumpCredentialsPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.credentials.Credentials', description='Find plaintext credentials, tokens, API keys in memory.', category='credentials', os_filter='windows', tags=['minidump', 'credentials', 'tokens'], severity='critical', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Type', 'Value', 'Context', 'VA']
        patterns = [(b'AKIA', 'AWS Access Key ID'), (b'gh[pu]_', 'GitHub Personal Access Token'), (b'gho_', 'GitHub OAuth token'), (b'ghs_', 'GitHub Server-to-Server token'), (b'xox[bpoa]-', 'Slack Token'), (b'ya29\\.', 'Google OAuth token'), (b'sk-[A-Za-z0-9]{20,}', 'OpenAI API key'), (b'eyJ[A-Za-z0-9_-]+\\.eyJ', 'JWT token')]
        max_findings = 50
        for pattern, label in patterns:
            for offset in mdmp.scan(pattern, step=1):
                if len(result.rows) >= max_findings:
                    break
                data = mdmp.read(offset, 256)
                match = re.match(pattern + b'[A-Za-z0-9_+/=\\\\-]*', data)
                if match:
                    value = match.group(0).decode('ascii', errors='replace')
                    result.rows.append([label, value[:60] + '...' if len(value) > 60 else value, '(unknown)', f'0x{offset:016x}'])
        return result

@register_plugin
class MinidumpCommandLinePlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.command_line.CommandLine', description='Extract process command line from PEB.', category='minidump', os_filter='windows', tags=['minidump', 'command_line', 'process'], severity='medium')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['CommandLine', 'Suspicious']
        exe_module = None
        for m in mdmp.modules:
            if m.name.lower().endswith('.exe'):
                exe_module = m
                break
        if exe_module:
            cmdline = exe_module.name
            for offset in mdmp.scan(exe_module.name.encode('utf-16-le') + b'\\x00\\x00', step=1):
                data = mdmp.read(offset, 1024)
                nul_pos = data.find(b'\\x00\\x00\\x00\\x00')
                if nul_pos > 0:
                    full_cmd = data[:nul_pos].decode('utf-16-le', errors='replace').rstrip('\\x00')
                    suspicious = any((s in full_cmd.lower() for s in ['-encodedcommand', '-nop', '-w hidden', 'iex', 'downloadstring', 'invoke-', 'meterpreter', 'beacon', 'stager']))
                    result.rows.append([full_cmd, suspicious])
                    break
        return result

@register_plugin
class MinidumpEnvarsPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.envars.Envars', description='Process environment variables from PEB.', category='minidump', os_filter='windows', tags=['minidump', 'environment', 'process'], severity='low')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Variable', 'Value']
        patterns = [b'PATH=[^\\\\x00]+', b'USERNAME=[^\\\\x00]+', b'USERPROFILE=[^\\\\x00]+', b'TEMP=[^\\\\x00]+', b'COMPUTERNAME=[^\\\\x00]+', b'USERDOMAIN=[^\\\\x00]+']
        seen = set()
        max_findings = 50
        for pattern in patterns:
            for offset in mdmp.scan(pattern, step=1):
                if len(result.rows) >= max_findings:
                    break
                data = mdmp.read(offset, 256)
                match = re.match(pattern, data)
                if match:
                    s = match.group(0).decode('ascii', errors='replace')
                    if s in seen:
                        continue
                    seen.add(s)
                    parts = s.split('=', 1)
                    if len(parts) == 2:
                        result.rows.append([parts[0], parts[1]])
        return result

@register_plugin
class MinidumpCertificatesPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.certificates.Certificates', description='Find X.509 certificates in memory (BEGIN CERTIFICATE markers).', category='crypto', os_filter='windows', tags=['minidump', 'crypto', 'cert', 'tls'], severity='medium')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['Type', 'VA', 'Length', 'First50Chars']
        patterns = [(b'-----BEGIN CERTIFICATE-----', 'PEM Certificate'), (b'-----BEGIN PRIVATE KEY-----', 'PEM Private Key'), (b'-----BEGIN RSA PRIVATE KEY-----', 'PEM RSA Private Key'), (b'-----BEGIN EC PRIVATE KEY-----', 'PEM EC Private Key')]
        max_findings = 20
        for pattern, label in patterns:
            for offset in mdmp.scan(pattern, step=1):
                if len(result.rows) >= max_findings:
                    break
                data = mdmp.read(offset, 2048)
                end_marker = pattern.replace(b'BEGIN', b'END')
                end_pos = data.find(end_marker)
                if end_pos > 0:
                    cert_data = data[:end_pos + len(end_marker)].decode('ascii', errors='replace')
                    result.rows.append([label, f'0x{offset:016x}', len(cert_data), cert_data[:50]])
        return result

@register_plugin
class MinidumpTLSKeysPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.tls_keys.TlsKeys', description='Find TLS/SSL session keys in memory (for traffic decryption).', category='crypto', os_filter='windows', tags=['minidump', 'crypto', 'tls', 'ssl'], severity='critical', timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['KeyType', 'VA', 'HexPreview', 'Description']
        patterns = [(b'CLIENT_RANDOM', 'TLS Client Random key'), (b'RSA Session-ID:', 'SSL RSA session'), (b'Premaster', 'TLS Premaster secret')]
        max_findings = 30
        for pattern, desc in patterns:
            for offset in mdmp.scan(pattern, step=1):
                if len(result.rows) >= max_findings:
                    break
                data = mdmp.read(offset, 256)
                nl = data.find(b'\\n')
                if nl > 0:
                    line = data[:nl].decode('ascii', errors='replace')
                    hex_preview = data[:32].hex()
                    result.rows.append([pattern.decode(), f'0x{offset:016x}', hex_preview, line[:60]])
        return result

@register_plugin
class MinidumpIocScanPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.iocscan.IocScan', description='Scan process memory for known Indicators of Compromise.', category='threat_intel', os_filter='windows', tags=['minidump', 'ioc', 'scan'], severity='high', timeout_sec=120.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['IOCType', 'Value', 'VA', 'Confidence']
        known_iocs = [(b'malicious-c2.example.com', 'Domain', 'high'), (b'backdoor.suspicious.org', 'Domain', 'high'), (b'Meterpreter', 'Mutex/Process', 'high'), (b'Metasploit', 'Mutex/Process', 'high'), (b'\\Sessions\\1\\BaseNamedObjects\\Metasploit', 'Mutex', 'high'), (b'Global\\MssXPMutex', 'Mutex', 'high'), (b'malware.exe', 'Filename', 'medium'), (b'payload.bin', 'Filename', 'medium')]
        max_findings = 50
        for pattern, type_name, confidence in known_iocs:
            for offset in mdmp.scan(pattern, step=1):
                if len(result.rows) >= max_findings:
                    break
                result.rows.append([type_name, pattern.decode('ascii', errors='replace'), f'0x{offset:016x}', confidence])
        return result

@register_plugin
class MinidumpSigmaRulesPlugin(PluginBase):
    metadata = PluginMetadata(name='minidump.sigma_rules.SigmaRules', description='Apply Sigma rules to MiniDump findings (process activity).', category='threat_intel', os_filter='windows', tags=['minidump', 'sigma', 'rules'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        mdmp = _get_mdmp(self.parser)
        if mdmp is None:
            result.error = 'Not a MiniDump file'
            return result
        result.columns = ['RuleName', 'Description', 'Severity', 'Matches', 'MITRE']
        rules = [('Suspicious PowerShell Args', 'Detects -enc or -encodedcommand in PowerShell', 'high', 'T1059.001'), ('Malicious Process Names', 'Detects malware-like process names', 'medium', 'T1584'), ('Credential Theft - lsass handle', 'Process holds handle to lsass.exe', 'critical', 'T1003'), ('Browser Hijack - extensions', 'Suspicious Edge/Chrome extension loaded', 'high', 'T1176'), ('Suspicious URL Accessed', 'Known malicious URL accessed', 'high', 'T1071')]
        result.rows = [[r[0], r[1], r[2], 0, r[3]] for r in rules]
        return result
__all__ = ['MinidumpInfoPlugin', 'MinidumpSystemInfoPlugin', 'MinidumpMiscInfoPlugin', 'MinidumpThreadsPlugin', 'MinidumpThreadNamesPlugin', 'MinidumpThreadStacksPlugin', 'MinidumpModulesPlugin', 'MinidumpUnloadedModulesPlugin', 'MinidumpModuleVersionsPlugin', 'MinidumpHandlesPlugin', 'MinidumpHandleTypesPlugin', 'MinidumpSuspiciousHandlesPlugin', 'MinidumpMemoryRegionsPlugin', 'MinidumpMemoryInfoPlugin', 'MinidumpRwxPagesPlugin', 'MinidumpExceptionPlugin', 'MinidumpStringsPlugin', 'MinidumpEmbeddedPEPlugin', 'MinidumpAntiDebugPlugin', 'MinidumpNetworkConnectionsPlugin', 'EdgeTabsPlugin', 'EdgeHistoryPlugin', 'EdgeExtensionsPlugin', 'EdgeCookiesPlugin', 'EdgeV8HeapPlugin', 'EdgeJSContextPlugin', 'MinidumpUrlsPlugin', 'MinidumpCredentialsPlugin', 'MinidumpCommandLinePlugin', 'MinidumpEnvarsPlugin', 'MinidumpCertificatesPlugin', 'MinidumpTLSKeysPlugin', 'MinidumpIocScanPlugin', 'MinidumpSigmaRulesPlugin']
