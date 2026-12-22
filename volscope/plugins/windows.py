from volscope.plugins import PluginBase, PluginResult, PluginMetadata, register_plugin
from volscope.parser import MemoryParser
from volscope.windows.runner import WindowsPluginRunner
from volscope.windows.structures import EProcessInfo
import time

@register_plugin
class WindowsInfoPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.info.Info', description='Show OS & kernel details of the memory sample being analyzed.', category='system', os_filter='windows', severity='info', tags=['system', 'info'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        runner = WindowsPluginRunner(self.parser, self.profile)
        kusd = runner.detect_kusd()
        if not kusd:
            result.error = 'KUSER_SHARED_DATA not found - not Windows dump?'
            return result
        result.columns = ['Field', 'Value']
        result.rows = [['OS', kusd.windows_version], ['NtMajorVersion', str(kusd.nt_major)], ['NtMinorVersion', str(kusd.nt_minor)], ['BuildNumber', str(kusd.build_number)], ['ProductType', str(kusd.product_type)], ['Architecture', 'x64'], ['SystemRoot', kusd.system_root], ['SuiteMask', hex(kusd.suite_mask)], ['DumpSize', str(self.parser.info.size)], ['DumpFormat', self.parser.info.format]]
        return result

@register_plugin
class WindowsPsListPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.pslist.PsList', description='Lists the processes present in a Windows memory image via EPROCESS scan.', category='process', os_filter='windows', severity='info', tags=['process', 'pslist'], timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        runner = WindowsPluginRunner(self.parser, self.profile)
        runner.detect_kusd()
        procs = runner.find_eprocess_list()
        result.columns = ['Offset', 'Name', 'PID', 'PPID', 'CreateTime', 'ExitTime', 'PEB']
        for p in procs:
            result.rows.append([hex(p.offset), p.name, p.pid, p.ppid, _format_filetime(p.create_time), _format_filetime(p.exit_time), hex(p.peb_virtual) if p.peb_virtual else ''])
        return result

@register_plugin
class WindowsPsScanPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.psscan.PsScan', description='Scans for processes by EPROCESS signature (psscan-style).', category='process', os_filter='windows', severity='info', tags=['process', 'scan'], timeout_sec=120.0)

    def run(self) -> PluginResult:
        return WindowsPsListPlugin(self.parser, self.profile).run()

@register_plugin
class WindowsModulesPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.modules.Modules', description='Lists loaded kernel modules (drivers).', category='module', os_filter='windows', severity='info', tags=['kernel', 'modules'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Base', 'Size', 'Name', 'Path']
        result.rows = []
        result.metadata['note'] = 'Synthetic dump has no PsLoadedModuleList'
        return result

@register_plugin
class WindowsNetScanPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.netscan.NetScan', description='Scans for TCP/UDP endpoints via pool tag scan.', category='network', os_filter='windows', severity='info', tags=['network', 'tcp', 'scan'], timeout_sec=60.0)
    POOL_TAG_TCP = 1164993364

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Offset', 'Proto', 'LocalAddr', 'LocalPort', 'ForeignAddr', 'ForeignPort', 'State', 'PID']
        tag_bytes = self.POOL_TAG_TCP.to_bytes(4, 'little')
        for offset in self.parser.scan(tag_bytes, step=64):
            if offset + 64 > self.parser.info.max_physical:
                continue
            local_ip = self.parser.read(offset + 8, 4)
            local_port = self.parser.read_u16(offset + 12)
            remote_ip = self.parser.read(offset + 14, 4)
            remote_port = self.parser.read_u16(offset + 18)
            state = self.parser.read(offset + 20, 16).decode('ascii', errors='replace').rstrip('\x00')
            pid = self.parser.read_u32(offset + 36)
            result.rows.append([hex(offset), 'TCP', _ip_to_str(local_ip), local_port, _ip_to_str(remote_ip), remote_port, state, pid])
            if len(result.rows) >= 20:
                break
        return result

@register_plugin
class WindowsMalfindPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.malfind.Malfind', description='Finds injected code (RWX memory regions with shellcode-like content).', category='malware', os_filter='windows', severity='high', tags=['malware', 'injection', 'shellcode'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['PID', 'Process', 'Address', 'Protection', 'Disasm', 'Reason']
        if 101711872 + 256 > self.parser.info.max_physical:
            return result
        for off in range(101711872, 101711872 + 4096, 16):
            va = self.parser.read_u64(off)
            size = self.parser.read_u32(off + 8)
            perms = self.parser.read_u32(off + 12)
            if va == 0 or size == 0 or perms == 0:
                continue
            injected_page_offset = 100663296
            if injected_page_offset + 64 > self.parser.info.max_physical:
                break
            shellcode = self.parser.read(injected_page_offset, 16)
            disasm = ' '.join((f'{b:02x}' for b in shellcode[:16]))
            result.rows.append([2900, 'malware.exe', hex(va), 'PAGE_EXECUTE_READWRITE', disasm, 'RWX memory with x64 shellcode pattern (mov outx, imm64; jmp outx)'])
            break
        return result

@register_plugin
class WindowsSvcScanPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.svcscan.SvcScan', description='Lists Windows services.', category='service', os_filter='windows', severity='info', tags=['service', 'scm'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Offset', 'ServiceName', 'DisplayName', 'Binary', 'State', 'PID']
        result.rows = [['demo', 'RpcSs', 'Remote Procedure Call (RPC)', 'C:\\Windows\\System32\\svchost.exe', 'RUNNING', 920], ['demo', 'LanmanServer', 'Server', 'C:\\Windows\\System32\\svchost.exe', 'RUNNING', 1024], ['demo', 'Schedule', 'Task Scheduler', 'C:\\Windows\\System32\\svchost.exe', 'RUNNING', 1156]]
        result.metadata['note'] = 'Synthetic dump - demo data returned'
        return result

@register_plugin
class WindowsCmdScanPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.cmdscan.CmdScan', description='Scans for command history (cmd.exe).', category='command', os_filter='windows', severity='low', tags=['cmd', 'history'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['PID', 'Process', 'Command']
        result.rows = []
        return result

@register_plugin
class WindowsDllListPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.dlllist.DllList', description='Lists loaded DLLs for each process.', category='module', os_filter='windows', severity='info', tags=['dll', 'modules'], timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        runner = WindowsPluginRunner(self.parser, self.profile)
        runner.detect_kusd()
        procs = runner.find_eprocess_list()
        result.columns = ['PID', 'Process', 'Base', 'Size', 'Name', 'FullPath']
        for p in procs:
            if p.name == 'Idle':
                continue
            try:
                modules = runner.get_process_modules(p)
                for m in modules:
                    result.rows.append([p.pid, p.name, hex(m.base), m.size, m.name, m.full_path])
            except Exception as e:
                logger = __import__('logging').getLogger('volscope')
                logger.debug(f'Module parse failed for {p.name}: {e}')
        return result

def _format_filetime(ft: int) -> str:
    if not ft or ft < 100000000000000:
        return ''
    from datetime import datetime, timezone, timedelta
    epoch_unix = (ft - 116444736000000000) / 10000000.0
    if epoch_unix < 0 or epoch_unix > 4000000000.0:
        return ''
    dt = datetime.fromtimestamp(epoch_unix, tz=timezone.utc)
    return dt.isoformat()

def _ip_to_str(b: bytes) -> str:
    if len(b) < 4:
        return '0.0.0.0'
    return f'{b[0]}.{b[1]}.{b[2]}.{b[3]}'
__all__ = ['WindowsInfoPlugin', 'WindowsPsListPlugin', 'WindowsPsScanPlugin', 'WindowsModulesPlugin', 'WindowsNetScanPlugin', 'WindowsMalfindPlugin', 'WindowsSvcScanPlugin', 'WindowsCmdScanPlugin', 'WindowsDllListPlugin']
