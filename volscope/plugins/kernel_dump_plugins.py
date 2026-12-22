from __future__ import annotations
import struct
from volscope.plugins import PluginBase, PluginResult, PluginMetadata, register_plugin
from volscope.parser import open_parser

@register_plugin
class WindowsKdbgInfoPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.kdbginfo.KdbgInfo', description='Show Windows kernel dump header info (signature, DTB, bugcheck, context, debugger data block).', os_filter='windows', category='kernel_dump', severity='info', tags=['windows', 'kdbginfo'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        header = getattr(self.parser, 'header', None)
        if header is None:
            result.error = 'Not a kernel dump (.dmp) - no header'
            result.metadata['hint'] = 'This plugin requires .dmp files. Use `volscope dump-info` to auto-reverse format.'
            return result
        result.columns = ['Field', 'Value']
        result.rows = [['Signature', f"{header.signature:#x} ('PAGE')"], ['ValidDump', f'{header.valid_dump:#x}'], ['Major.Minor', f'{header.major_version}.{header.minor_version}'], ['DumpType', f'{header.dump_type} ({header.dump_type_name})'], ['MachineImageType', f'{header.machine_image_type:#x}'], ['Is64Bit', str(header.is_64bit)], ['DirectoryTableBase', f'{header.directory_table_base:#x}'], ['PfnDatabase', f'{header.pfn_database:#x}'], ['PsLoadedModuleList', f'{header.ps_loaded_module_list:#x}'], ['PsActiveProcessHead', f'{header.ps_active_process_head:#x}'], ['NumberProcessors', str(header.number_processors)], ['BugCheckCode', f'{header.bug_check.code:#x} ({header.bug_check.name})'], ['BugCheckParam0', f'{header.bug_check.parameters[0]:#x}' if len(header.bug_check.parameters) > 0 else ''], ['BugCheckParam1', f'{header.bug_check.parameters[1]:#x}' if len(header.bug_check.parameters) > 1 else ''], ['BugCheckParam2', f'{header.bug_check.parameters[2]:#x}' if len(header.bug_check.parameters) > 2 else ''], ['BugCheckParam3', f'{header.bug_check.parameters[3]:#x}' if len(header.bug_check.parameters) > 3 else ''], ['KdDebuggerDataBlockPtr', f'{header.kd_debugger_data_block_ptr:#x}'], ['ContextRecord', 'Present (see windows.context.Context plugin)'], ['SystemTime', f'{header.system_time:#x}'], ['Comment', header.comment], ['PhysicalMemoryRuns', str(header.physical_memory_block.number_of_runs)], ['PhysicalMemoryPages', str(header.physical_memory_block.number_of_pages)]]
        for i, run in enumerate(header.physical_memory_block.runs[:5]):
            result.rows.append([f'PhysRun[{i}].BasePage', f'{run.base_page} (phys {run.start_phys:#x})'])
            result.rows.append([f'PhysRun[{i}].PageCount', f'{run.page_count} (size {run.page_count * 4096:#x})'])
        result.metadata['dump_format'] = 'windows-kernel-dump'
        result.metadata['dump_type'] = header.dump_type_name
        return result

@register_plugin
class WindowsBugCheckPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.bugcheck.BugCheck', description='Show BugCheck code and parameters from kernel dump.', os_filter='windows', category='kernel_dump', severity='high', tags=['windows', 'bugcheck'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        header = getattr(self.parser, 'header', None)
        if header is None:
            result.error = 'Not a kernel dump - no bugcheck info'
            return result
        bc = header.bug_check
        result.columns = ['Field', 'Value']
        result.rows = [['BugCheckCode', f'{bc.code:#x}'], ['BugCheckName', bc.name], ['Param0', f'{bc.parameters[0]:#x}' if len(bc.parameters) > 0 else ''], ['Param1', f'{bc.parameters[1]:#x}' if len(bc.parameters) > 1 else ''], ['Param2', f'{bc.parameters[2]:#x}' if len(bc.parameters) > 2 else ''], ['Param3', f'{bc.parameters[3]:#x}' if len(bc.parameters) > 3 else '']]
        explanations = {123: 'INACCESSIBLE_BOOT_DEVICE: Windows could not access the boot device. Check storage drivers.', 10: 'IRQL_NOT_LESS_OR_EQUAL: Kernel-mode driver accessed paged memory at elevated IRQL.', 30: 'KMODE_EXCEPTION_NOT_HANDLED: kernel-mode exception was not handled.', 59: 'SYSTEM_SERVICE_EXCEPTION: Error in system service.', 80: 'PAGE_FAULT_IN_NONPAGED_AREA: Invalid memory reference in non-paged area.', 209: 'DRIVER_IRQL_NOT_LESS_OR_EQUAL: Driver accessed memory at elevated IRQL.', 159: 'DRIVER_POWER_STATE_FAILURE: driver mishandled a power state transition.', 194: 'BAD_POOL_CALLER: Invalid pool allocation call.', 226: 'MANUALLY_INITIATED_CRASH: crash manually triggered (Ctrl+ScrollLock).', 265: 'CRITICAL_STRUCTURE_CORRUPTION: kernel structure patched - possible rootkit.', 307: 'DPC_WATCHDOG_VIOLATION: DPC routine overrun deadline.'}
        explanation = explanations.get(bc.code, 'No specific explanation for this bugcheck.')
        result.rows.append(['Explanation', explanation])
        return result

@register_plugin
class WindowsContextPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.context.Context', description='Show CPU registers at crash time (CONTEXT64).', os_filter='windows', category='kernel_dump', severity='info', tags=['windows', 'context'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        header = getattr(self.parser, 'header', None)
        if header is None or header.context_record is None:
            result.error = 'No context record (not a kernel dump or not x64)'
            return result
        ctx = header.context_record
        result.columns = ['Register', 'Value']
        regs = [('RAX', ctx.rax), ('RBX', ctx.rbx), ('RCX', ctx.rcx), ('RDX', ctx.rdx), ('RSI', ctx.rsi), ('RDI', ctx.rdi), ('RBP', ctx.rbp), ('RSP', ctx.rsp), ('R8', ctx.r8), ('R9', ctx.r9), ('R10', ctx.r10), ('R11', ctx.r11), ('R12', ctx.r12), ('R13', ctx.r13), ('R14', ctx.r14), ('R15', ctx.r15), ('RIP', ctx.rip), ('EFLAGS', ctx.eflags), ('SegCs', ctx.seg_cs), ('SegDs', ctx.seg_ds), ('SegEs', ctx.seg_es), ('SegFs', ctx.seg_fs), ('SegGs', ctx.seg_gs), ('SegSs', ctx.seg_ss), ('Dr0', ctx.dr0), ('Dr1', ctx.dr1), ('Dr2', ctx.dr2), ('Dr3', ctx.dr3), ('Dr6', ctx.dr6), ('Dr7', ctx.dr7)]
        for name, val in regs:
            result.rows.append([name, f'{val:#x}'])
        return result

@register_plugin
class WindowsExceptionPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.exception.Exception', description='Show exception record from kernel dump.', os_filter='windows', category='kernel_dump', severity='high', tags=['windows', 'exception'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        header = getattr(self.parser, 'header', None)
        if header is None or header.exception_record is None:
            result.error = 'No exception record'
            return result
        exc = header.exception_record
        result.columns = ['Field', 'Value']
        result.rows = [['ExceptionCode', f'{exc.exception_code:#x}'], ['ExceptionName', exc.name], ['ExceptionFlags', f'{exc.exception_flags:#x}'], ['ExceptionAddress', f'{exc.exception_address:#x}'], ['NumberParameters', str(exc.number_parameters)]]
        for i, p in enumerate(exc.exception_information):
            result.rows.append([f'Information[{i}]', f'{p:#x}'])
        return result

@register_plugin
class WindowsDumpInfoPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.dumpinfo.DumpInfo', description='Auto-reverse engineer the dump format - show file signatures, headers, format detection.', os_filter=None, category='system', severity='info', tags=['windows', 'linux', 'dumpinfo', 'auto-reverse'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Field', 'Value']
        try:
            with open(self.parser.path, 'rb') as f:
                sig = f.read(64)
        except Exception as e:
            sig = b''
            result.error = f'Cannot read file: {e}'
            return result
        info = self.parser.info
        result.rows = [['FilePath', str(info.path)], ['FileSize', f'{info.size:,} bytes ({info.size / 1024 / 1024:.1f} MB)'], ['DetectedFormat', info.format], ['DetectedArch', info.arch]]
        sig_page_le = struct.pack('<I', 1346455365)
        sig_page_be = b'PAGE'
        sig_mdmp = b'MDMP'
        if sig[:4] == sig_page_be or sig[:4] == sig_page_le or sig[:4] == b'PAGE':
            result.rows.append(['MagicSignature', f'PAGE (Windows kernel dump, bytes: {sig[:4]!r})'])
            result.rows.append(['ReverseEngineeredFormat', 'windows-kernel-dump (.dmp)'])
            valid_bytes = sig[4:8]
            valid_dump_str = f'{valid_bytes!r}'
            if valid_bytes == b'PGE4':
                valid_dump_str += ' (x64)'
            elif valid_bytes == b'PGE2':
                valid_dump_str += ' (x86)'
            elif valid_bytes == b'DUMP':
                valid_dump_str += ' (legacy)'
            result.rows.append(['ValidDump', valid_dump_str])
            header = getattr(self.parser, 'header', None)
            if header:
                result.rows.append(['DumpType', f'{header.dump_type} ({header.dump_type_name})'])
                result.rows.append(['MachineType', f'{header.machine_image_type:#x}'])
                result.rows.append(['Is64Bit', str(header.is_64bit)])
                result.rows.append(['DTB', f'{header.directory_table_base:#x}'])
                result.rows.append(['BugCheck', f'{header.bug_check.code:#x} ({header.bug_check.name})'])
                result.rows.append(['NumProcessors', str(header.number_processors)])
                if header.context_record:
                    result.rows.append(['CrashRIP', f'{header.context_record.rip:#x}'])
                if header.exception_record:
                    result.rows.append(['ExceptionCode', f'{header.exception_record.exception_code:#x} ({header.exception_record.name})'])
        elif sig[:5] == b'KDUMP':
            result.rows.append(['MagicSignature', 'KDUMP (Linux kernel crash dump)'])
            result.rows.append(['ReverseEngineeredFormat', 'linux-kdump (.dmp / .vmcore)'])
            from volscope.parser.linux_kdump import LinuxKdumpParser
            try:
                kparser = LinuxKdumpParser(str(self.parser.path))
                result.rows.append(['KdumpFormat', kparser.format])
                result.rows.append(['KdumpSegments', str(len(kparser.segments))])
                result.rows.append(['KdumpMaxPhysical', f'{kparser.max_physical:#x}'])
                if kparser.vmcoreinfo:
                    result.rows.append(['OSRelease', kparser.vmcoreinfo.os_release])
                    result.rows.append(['PageSize', str(kparser.vmcoreinfo.page_size)])
                kparser.close()
            except Exception as e:
                result.rows.append(['KdumpParseError', str(e)])
        elif sig[:4] == b'\x7fELF':
            result.rows.append(['MagicSignature', 'ELF (Executable and Linkable Format)'])
            result.rows.append(['ReverseEngineeredFormat', 'linux-kdump-elf (.vmcore)'])
            ei_class = sig[4]
            arch = '64-bit' if ei_class == 2 else '32-bit' if ei_class == 1 else 'unknown'
            result.rows.append(['ELFClass', arch])
            ei_data = sig[5]
            endian = 'Little-Endian' if ei_data == 1 else 'Big-Endian' if ei_data == 2 else 'unknown'
            result.rows.append(['ELFEndian', endian])
            from volscope.parser.linux_kdump import LinuxKdumpParser
            try:
                kparser = LinuxKdumpParser(str(self.parser.path))
                result.rows.append(['KdumpSegments', str(len(kparser.segments))])
                if kparser.vmcoreinfo:
                    result.rows.append(['OSRelease', kparser.vmcoreinfo.os_release])
                kparser.close()
            except Exception as e:
                result.rows.append(['KdumpParseError', str(e)])
        elif sig[:4] == b'LiME':
            result.rows.append(['MagicSignature', 'LiME (Linux Memory Extractor)'])
            result.rows.append(['ReverseEngineeredFormat', 'linux-lime (.lime)'])
        elif sig[:4] == b'MDMP':
            result.rows.append(['MagicSignature', 'MDMP (Windows MiniDump - user-mode process)'])
            result.rows.append(['ReverseEngineeredFormat', 'windows-minidump (.dmp)'])
            try:
                from volscope.parser.minidump import MiniDumpParser
                mdmp = MiniDumpParser(str(self.parser.path))
                h = mdmp.header
                result.rows.append(['MiniDumpStreams', str(h.number_of_streams)])
                result.rows.append(['MiniDumpFlags', f"0x{h.flags:x} ({', '.join(h.flag_names)})"])
                if mdmp.system_info:
                    si = mdmp.system_info
                    result.rows.append(['OS', si.os_version])
                    result.rows.append(['Architecture', si.arch_name])
                if mdmp.misc_info:
                    result.rows.append(['ProcessId', str(mdmp.misc_info.process_id)])
                result.rows.append(['Modules', str(len(mdmp.modules))])
                result.rows.append(['Threads', str(len(mdmp.threads))])
                result.rows.append(['MemoryRanges', str(len(mdmp.memory_ranges))])
                result.rows.append(['Handles', str(len(mdmp.handles))])
                mdmp.close()
            except Exception as e:
                result.rows.append(['MiniDumpParseError', str(e)])
        else:
            found_kusd = False
            for cand_off in [262144, 4292804608, 65536, 131072, 327680, 393216]:
                if cand_off + 64 > info.size:
                    continue
                try:
                    with open(self.parser.path, 'rb') as f:
                        f.seek(cand_off + 48)
                        test_sig = f.read(12)
                except Exception:
                    continue
                if test_sig.startswith(b'C:\\'):
                    result.rows.append(['MagicSignature', f'C:\\Windows signature at file offset {cand_off:#x} (KUSER_SHARED_DATA)'])
                    result.rows.append(['ReverseEngineeredFormat', 'windows-raw-dump (.raw/.vmem)'])
                    found_kusd = True
                    break
            if not found_kusd:
                result.rows.append(['MagicSignature', f'Unknown: {sig[:8]!r}'])
                result.rows.append(['ReverseEngineeredFormat', 'unknown (raw?)'])
        hex_dump = ' '.join((f'{b:02x}' for b in sig[:32]))
        result.rows.append(['First32Bytes (hex)', hex_dump])
        ascii_dump = ''.join((chr(b) if 32 <= b < 127 else '.' for b in sig[:32]))
        result.rows.append(['First32Bytes (ASCII)', ascii_dump])
        hex_dump2 = ' '.join((f'{b:02x}' for b in sig[32:64]))
        result.rows.append(['Bytes 32-64 (hex)', hex_dump2])
        result.metadata['reverse_engineered'] = True
        result.metadata['format'] = info.format
        return result

@register_plugin
class LinuxKdumpInfoPlugin(PluginBase):
    metadata = PluginMetadata(name='linux.kdumpinfo.KdumpInfo', description='Show Linux kdump header info and VMCOREINFO.', os_filter='linux', category='system', severity='info', tags=['kdumpinfo'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        from volscope.parser.linux_kdump import LinuxKdumpParser
        try:
            kparser = LinuxKdumpParser(str(self.parser.path))
        except Exception as e:
            result.error = f'Not a Linux kdump: {e}'
            return result
        try:
            result.columns = ['Field', 'Value']
            result.rows = [['FilePath', str(kparser.path)], ['FileSize', f'{kparser.size:,} bytes ({kparser.size / 1024 / 1024:.1f} MB)'], ['Format', kparser.format], ['Segments', str(len(kparser.segments))], ['MaxPhysical', f'{kparser.max_physical:#x}']]
            if kparser.vmcoreinfo:
                vmi = kparser.vmcoreinfo
                result.rows.append(['OSRelease', vmi.os_release])
                result.rows.append(['KernelVersion', vmi.kernel_version])
                result.rows.append(['PageSize', str(vmi.page_size)])
                result.rows.append(['SymbolCount', str(len(vmi.symbols))])
                for i, (sym, off) in enumerate(list(vmi.symbols.items())[:5]):
                    result.rows.append([f'Symbol[{i}]', f'{sym} = {off:#x}'])
            for i, seg in enumerate(kparser.segments[:5]):
                result.rows.append([f'Segment[{i}]', f'phys {seg.phys_start:#x}-{seg.phys_end:#x} (size {seg.size:#x}) at file_off {seg.file_offset:#x}'])
        finally:
            kparser.close()
        return result
__all__ = ['WindowsKdbgInfoPlugin', 'WindowsBugCheckPlugin', 'WindowsContextPlugin', 'WindowsExceptionPlugin', 'WindowsDumpInfoPlugin', 'LinuxKdumpInfoPlugin']
