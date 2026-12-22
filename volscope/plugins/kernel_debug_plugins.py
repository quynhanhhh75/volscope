from __future__ import annotations
from volscope.plugins import PluginBase, PluginResult, PluginMetadata, register_plugin

@register_plugin
class WindowsKdDebuggerPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.kddebugger.KdDebugger', description='Show full KDDEBUGGER_DATA64 fields (KernBase, PsLoadedModuleList, SizeOfEPROCESS, etc.).', os_filter='windows', category='kernel_dump', severity='info', tags=['windows', 'kddebugger'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        kparser = getattr(self.parser, '_kparser', None)
        if kparser is None or kparser.header is None:
            result.error = 'This plugin requires a kernel dump (.dmp)'
            return result
        kdblock = kparser.parse_kd_debugger_data()
        if kdblock is None:
            result.error = 'Could not parse KdDebuggerDataBlock - KdDebugger may be disabled or the pointer is null'
            return result
        result.columns = ['Field', 'Value']
        result.rows = [['KdDebuggerDataBlockPtr', f'{kparser.header.kd_debugger_data_block_ptr:#x}'], ['KernBase', f'{kdblock.kern_base:#x}'], ['PsLoadedModuleList', f'{kdblock.ps_loaded_module_list:#x}'], ['PsActiveProcessHead', f'{kdblock.ps_active_process_head:#x}'], ['PsLoadedModuleCount', str(kdblock.ps_loaded_module_count)], ['PsActiveProcessCount', str(kdblock.ps_active_process_count)], ['PsIdleProcess', f'{kdblock.ps_idle_process:#x}'], ['PspCidTable', f'{kdblock.psp_cid_table:#x}'], ['MmPfnDatabase', f'{kdblock.mm_pfn_database:#x}'], ['SizeOfEPROCESS', f'{kdblock.size_of_eprocess:#x}'], ['SizeOfETHREAD', f'{kdblock.size_of_ethread:#x}'], ['SizeOfPeb', f'{kdblock.size_of_peb:#x}'], ['SizeOfTeb', f'{kdblock.size_of_teb:#x}'], ['IsPresent', str(kdblock.is_present)]]
        result.metadata['note'] = 'KDDEBUGGER_DATA64 parsed via KdDebuggerDataBlock virtual pointer'
        return result

@register_plugin
class WindowsDebugPortPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.debugport.DebugPort', description='Detect if kernel debugger was enabled at crash time.', os_filter='windows', category='debug', severity='info', tags=['windows', 'debugport'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        kparser = getattr(self.parser, '_kparser', None)
        if kparser is None:
            result.error = 'This plugin requires a kernel dump (.dmp)'
            return result
        result.columns = ['Field', 'Value']
        kdblock_ptr = kparser.header.kd_debugger_data_block_ptr
        kdblock_ptr_nonzero = kdblock_ptr != 0
        result.rows.append(['KdDebuggerDataBlockPtr', f'{kdblock_ptr:#x}'])
        result.rows.append(['KdDebuggerDataBlockPtrNonZero', str(kdblock_ptr_nonzero)])
        kd_sec_ver = kparser.header.kd_secondary_version
        result.rows.append(['KdSecondaryVersion', f'{kd_sec_ver}'])
        result.rows.append(['KdSecondaryVersionSet', str(kd_sec_ver != 0)])
        kdblock = kparser.parse_kd_debugger_data()
        if kdblock and kdblock.is_present:
            result.rows.append(['KDDEBUGGER_DATA64.Present', 'True'])
            result.rows.append(['KDDEBUGGER_DATA64.KernBase', f'{kdblock.kern_base:#x}'])
            kern_base_valid = bool(18446735277616529408 <= kdblock.kern_base <= 18446744073709551615) or kdblock.raw_bytes[:4] == b'KDBG'
            result.rows.append(['KernBaseValid', str(kern_base_valid)])
            is_enabled = kdblock_ptr_nonzero and kdblock.is_present and kern_base_valid and (kd_sec_ver != 0)
        else:
            result.rows.append(['KDDEBUGGER_DATA64.Present', 'False'])
            is_enabled = kdblock_ptr_nonzero and kd_sec_ver != 0
        result.rows.append(['KdDebuggerEnabled', str(is_enabled)])
        result.rows.append(['DumpType', kparser.header.dump_type_name])
        result.rows.append(['ProductType', str(kparser.header.product_type)])
        result.rows.append(['SuiteMask', f'0x{kparser.header.suite_mask:X}'])
        if is_enabled:
            explanation = 'Kernel debugger was enabled at crash time. Possibly a dev/test machine, not production.'
        else:
            explanation = 'Kernel debugger was disabled at crash time. This is a production machine.'
        result.rows.append(['Explanation', explanation])
        result.metadata['kd_debugger_enabled'] = is_enabled
        return result

@register_plugin
class WindowsLoadedModulesPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.loadedmodules.LoadedModules', description='List loaded kernel modules via PsLoadedModuleList (real list walk).', os_filter='windows', category='module', severity='info', tags=['windows', 'loadedmodules'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        kparser = getattr(self.parser, '_kparser', None)
        if kparser is None:
            result.error = 'This plugin requires a kernel dump (.dmp)'
            return result
        kdblock = kparser.parse_kd_debugger_data()
        if kdblock is None:
            result.error = 'KdDebuggerDataBlock no parse done'
            return result
        ps_loaded_list = kdblock.ps_loaded_module_list
        if ps_loaded_list == 0:
            result.error = 'PsLoadedModuleList = 0 - no module list'
            return result
        result.columns = ['Base', 'Size', 'Name', 'FullPath']
        max_phys = 0
        if kparser.header.physical_memory_block and kparser.header.physical_memory_block.runs:
            max_phys = max((run.end_phys for run in kparser.header.physical_memory_block.runs))
        elif kparser.header.bmp_header:
            max_phys = kparser.header.bmp_header.pages * 4096
        elif kparser.header.rdmp_header:
            max_phys = kparser.header.rdmp_header.total_pages * 4096
        is_physical_as_virtual = 4096 <= ps_loaded_list < max_phys and ps_loaded_list & 4095 == 0
        modules_found: list = []
        walk_method = 'physical'
        if is_physical_as_virtual:
            modules_found = self._walk_ldr_list_physical(kparser, ps_loaded_list)
        else:
            walk_method = 'vat'
            try:
                from volscope.windows.vat import WindowsVirtualAddressTranslator
                dtb = kparser.header.directory_table_base
                if dtb:
                    vat = WindowsVirtualAddressTranslator(kparser, dtb)
                    modules_found = self._walk_ldr_list_vat(kparser, vat, ps_loaded_list)
            except Exception as e:
                logger.warning(f'VAT walk failed: {e}')
            if not modules_found:
                for delta in (18446735277616529408, 18446603336221196288, 18446612132314218496):
                    pa = ps_loaded_list - delta
                    if 0 <= pa < max_phys:
                        modules_found = self._walk_ldr_list_physical(kparser, pa)
                        if modules_found:
                            walk_method = f'physical-delta-{delta:#x}'
                            break
        result.rows = modules_found
        result.metadata['ps_loaded_module_list'] = f'{ps_loaded_list:#x}'
        result.metadata['modules_count'] = len(modules_found)
        result.metadata['walk_method'] = walk_method
        return result

    def _walk_ldr_list_physical(self, kparser, head_phys: int) -> list[list[str]]:
        modules_found: list[list[str]] = []
        seen: set[int] = set()
        head_flink = kparser.read_physical(head_phys, 8)
        if len(head_flink) < 8:
            return modules_found
        import struct
        flink = struct.unpack('<Q', head_flink)[0]
        if flink == 0:
            return modules_found
        current = flink
        for _ in range(200):
            if current in seen or current == head_phys or current == 0:
                break
            seen.add(current)
            try:
                entry_bytes = kparser.read_physical(current, 112)
                if len(entry_bytes) < 112:
                    break
                dll_base = struct.unpack_from('<Q', entry_bytes, 48)[0]
                size_image = struct.unpack_from('<I', entry_bytes, 64)[0]
                base_len = struct.unpack_from('<H', entry_bytes, 88)[0]
                base_buf = struct.unpack_from('<Q', entry_bytes, 96)[0]
                base_name = ''
                if base_len > 0 and base_buf != 0:
                    base_str_bytes = kparser.read_physical(base_buf, base_len)
                    base_name = base_str_bytes.decode('utf-16-le', errors='replace').rstrip('\x00')
                full_len = struct.unpack_from('<H', entry_bytes, 72)[0]
                full_buf = struct.unpack_from('<Q', entry_bytes, 80)[0]
                full_path = ''
                if full_len > 0 and full_buf != 0:
                    full_str_bytes = kparser.read_physical(full_buf, full_len)
                    full_path = full_str_bytes.decode('utf-16-le', errors='replace').rstrip('\x00')
                if base_name or dll_base:
                    modules_found.append([f'{dll_base:#x}', str(size_image), base_name, full_path])
                next_flink_bytes = kparser.read_physical(current, 8)
                next_flink = struct.unpack('<Q', next_flink_bytes)[0]
                if next_flink == flink or next_flink == current:
                    break
                current = next_flink
            except Exception:
                break
        return modules_found

    def _walk_ldr_list_vat(self, kparser, vat, head_va: int) -> list[list[str]]:
        import struct
        modules_found: list[list[str]] = []
        seen: set[int] = set()
        try:
            flink = vat.read_u64_virt(head_va)
        except Exception:
            return modules_found
        if flink == 0:
            return modules_found
        current = flink
        for _ in range(200):
            if current in seen or current == head_va or current == 0:
                break
            seen.add(current)
            try:
                dll_base = vat.read_u64_virt(current + 48)
                size_image = vat.read_u32_virt(current + 64)
                base_len = vat.read_u16_virt(current + 88)
                base_buf = vat.read_u64_virt(current + 96)
                base_name = ''
                if base_len > 0 and base_buf != 0:
                    base_name = vat.read_wstring_virt(base_buf, base_len // 2)
                full_len = vat.read_u16_virt(current + 72)
                full_buf = vat.read_u64_virt(current + 80)
                full_path = ''
                if full_len > 0 and full_buf != 0:
                    full_path = vat.read_wstring_virt(full_buf, full_len // 2)
                if base_name or dll_base:
                    modules_found.append([f'{dll_base:#x}', str(size_image), base_name, full_path])
                next_flink = vat.read_u64_virt(current)
                if next_flink == flink or next_flink == current:
                    break
                current = next_flink
            except Exception:
                break
        return modules_found

@register_plugin
class WindowsKdNotPresentPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.kdnotpresent.KdNotPresent', description='Detect KdDebuggerNotPresent state from kernel dump.', os_filter='windows', category='debug', severity='info', tags=['windows', 'kdnotpresent'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        kparser = getattr(self.parser, '_kparser', None)
        if kparser is None:
            result.error = 'This plugin requires a kernel dump (.dmp)'
            return result
        result.columns = ['Field', 'Value']
        kdblock_ptr = kparser.header.kd_debugger_data_block_ptr
        kd_sec_ver = kparser.header.kd_secondary_version
        kdblock = kparser.parse_kd_debugger_data()
        kdblock_present = kdblock is not None and kdblock.is_present
        kern_base_valid = False
        if kdblock_present:
            kern_base_valid = bool(18446735277616529408 <= kdblock.kern_base <= 18446744073709551615) or kdblock.raw_bytes[:4] == b'KDBG'
        kd_debugger_enabled = bool(kdblock_ptr != 0 and kdblock_present and kern_base_valid)
        if kd_sec_ver != 0 and kdblock_present and kern_base_valid:
            kd_not_present = False
            kd_not_present_str = 'False (debugger attached/active)'
        elif kdblock_ptr != 0 and (not kdblock_present):
            kd_not_present = True
            kd_not_present_str = 'True (debugger configured but not active at crash)'
        else:
            kd_not_present = True
            kd_not_present_str = 'True (debugger not configured)'
        kdp_debug_state = 0
        if kd_debugger_enabled:
            kdp_debug_state |= 1
        if kd_not_present:
            kdp_debug_state |= 2
        result.rows = [['KdDebuggerDataBlockPtr', f'{kdblock_ptr:#x}'], ['KdSecondaryVersion', str(kd_sec_ver)], ['KDDEBUGGER_DATA64.Present', str(kdblock_present)], ['KernBaseValid', str(kern_base_valid)], ['KdDebuggerEnabled', str(kd_debugger_enabled)], ['KdDebuggerNotPresent', str(kd_not_present)], ['KdDebuggerNotPresent.Description', kd_not_present_str], ['KdpDebugStateSelect (approx)', f'{kdp_debug_state:#x} (bits: enabled={kd_debugger_enabled}, not_present={kd_not_present}, block_disable=False)'], ['KdDebuggerEnabled bit (0x1)', 'Set' if kdp_debug_state & 1 else 'Not set'], ['KdDebuggerNotPresent bit (0x2)', 'Set' if kdp_debug_state & 2 else 'Not set'], ['KdBlockDisable bit (0x4)', 'Not set']]
        if kd_not_present and (not kd_debugger_enabled):
            conclusion = 'Production machine: debugger not configured. A crash dump will carry full detail.'
        elif kd_debugger_enabled and (not kd_not_present):
            conclusion = 'Dev/test machine: debugger active. Expect extra runtime overhead.'
        else:
            conclusion = 'Mixed state: debugger configured but not active at crash time.'
        result.rows.append(['Conclusion', conclusion])
        result.metadata['kd_debugger_not_present'] = kd_not_present
        result.metadata['kd_debugger_enabled'] = kd_debugger_enabled
        result.metadata['kdp_debug_state_select'] = kdp_debug_state
        return result
__all__ = ['WindowsKdDebuggerPlugin', 'WindowsDebugPortPlugin', 'WindowsLoadedModulesPlugin', 'WindowsKdNotPresentPlugin']
