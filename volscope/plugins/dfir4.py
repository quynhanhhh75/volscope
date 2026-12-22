from __future__ import annotations
import time
from volscope.plugins import PluginBase, PluginResult, PluginMetadata, register_plugin
from volscope.parser import MemoryParser
logger = __import__('logging').getLogger('volscope.plugins.dfir4')

@register_plugin
class PsListKdbgPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.pslist2.PsListKdbg', description='Walk PsActiveProcessHead from KDBG - the canonical kernel linked list.', category='process', os_filter='windows', tags=['process', 'kdbg', 'dkom'], timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        from volscope.windows.kdbg import KdbgEngine
        eng = KdbgEngine(self.parser)
        ctx = eng.locate()
        if ctx is None:
            result.error = 'KPCR/KDBG not found (real Windows x86/x64 dumps only)'
            return result
        result.metadata['kdbg'] = ctx.summary()
        if ctx.arch == 'x86':
            lay = eng.derive_layout_x86()
            if lay is None:
                result.error = 'Could not auto-derive the _EPROCESS layout'
                return result
            procs = eng.walk_processes(lay)
            result.columns = ['Offset', 'Name', 'PID', 'PPID', 'DTB', 'PEB']
            for p in procs:
                from volscope.plugins.windows import _format_filetime
                result.rows.append([hex(p.offset), p.name, p.pid, p.ppid, hex(p.directory_table_base), hex(p.peb_virtual) if p.peb_virtual else ''])
            result.metadata['layout'] = lay.to_dict()
            mods = eng.walk_modules()
            result.metadata['module_count'] = len(mods)
        else:
            result.error = 'x64 layout needs a build profile - use windows.pslist.PsList instead'
        return result

@register_plugin
class PsXviewPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.psxview.PsXview', description='Diff PsList vs PsScan to catch DKOM hidden processes.', category='malware', os_filter='windows', severity='high', tags=['dkom', 'psxview', 'hidden'], timeout_sec=120.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        from volscope.windows.psxview import PsXviewEngine
        report = PsXviewEngine(self.parser).run()
        if not report.get('supported'):
            result.error = report.get('reason', 'KDBG unavailable')
            result.metadata['reason'] = report.get('reason', '')
            return result
        result.columns = ['Name', 'PID', 'PPID', 'Offset', 'InPsList', 'InPsScan', 'Verdict', 'Severity']
        result.rows = [[r['name'], r['pid'], r['ppid'], r['offset'], r['in_pslist'], r['in_psscan'], r['verdict'], r['severity']] for r in report['records']]
        result.metadata['pslist_count'] = report['pslist_count']
        result.metadata['psscan_count'] = report['psscan_count']
        result.metadata['hidden_dkom'] = report['hidden_dkom']
        result.metadata['freed_copies'] = report.get('freed_pool_copies', {})
        return result

@register_plugin
class MalfindVadPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.malfind2.MalfindVad', description='VAD-tree malfind + shellcode signatures (full-dump fallback supported).', category='malware', os_filter='windows', severity='high', tags=['malfind', 'vad', 'injection'], timeout_sec=180.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        from volscope.windows.vad import MalfindEngine
        report = MalfindEngine(self.parser).run()
        result.columns = ['PID', 'Process', 'Address', 'Protection', 'Signature', 'Reason']
        for f in report.get('findings', []):
            result.rows.append([f.get('pid', 0), f.get('process', ''), f.get('vad_start', f.get('physical_offset', '')), f.get('protection', 'SCAN'), f.get('signature', 'none')[:24], f.get('reason', '')])
        result.metadata['scanned_processes'] = report.get('scanned_processes', 0)
        if report.get('note'):
            result.metadata['note'] = report['note']
        return result

@register_plugin
class C2ScanPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.c2scan.C2Scan', description='Extract C2 configs: Cobalt Strike, Sliver, BRc4, Havoc, Mythic, Empire.', category='malware', os_filter='windows', severity='critical', tags=['c2', 'cobaltstrike', 'sliver'], timeout_sec=180.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        from volscope.windows.langdetect import C2ScanEngine
        findings = C2ScanEngine(self.parser).hunt()
        result.columns = ['Framework', 'Offset', 'Evidence']
        for f in findings:
            evidence = f.get('c2_urls') or f.get('user_agent') or f.get('matchesed') or ', '.join(f.get('sliver_evidence', []) or [])
            result.rows.append([f.get('framework', f.get('c2', '?')), f.get('offset', ''), str(evidence)[:120]])
        result.metadata['findings'] = findings
        return result

@register_plugin
class LangDetectPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.langdetect.LangDetect', description='Detect Go/Rust/.NET/Python/Nim/PowerShell per process + Go implants.', category='system', os_filter='windows', tags=['langdetect', 'go', 'implant'], timeout_sec=120.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        from volscope.windows.langdetect import LangDetectEngine
        eng = LangDetectEngine(self.parser)
        rows = eng.run().get('rows', [])
        result.columns = ['PID', 'Process', 'Lang', 'Confidence', 'Evidence']
        result.rows = [[r['pid'], r['process'], r['lang'], r['confidence'], r['evidence']] for r in rows]
        implants = eng.scan_dump_go_implants()
        result.metadata['go_implants'] = [i for i in implants if i.get('is_sliver')][:10]
        return result

@register_plugin
class HiveListPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.registry2.HiveList', description='List registry hives loaded in RAM (CMHIVE + \\REGISTRY\\MACHINE strings).', category='registry', os_filter='windows', tags=['registry', 'hivelist'], timeout_sec=120.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        from volscope.windows.registry import HiveListEngine
        hives = HiveListEngine(self.parser).run()
        result.columns = ['Hive Path', 'BaseBlock', 'Source']
        for h in hives[:100]:
            result.rows.append([h.get('full_path', ''), h.get('base_block', ''), h.get('source', '')])
        result.metadata['hive_count'] = len(hives)
        return result

@register_plugin
class ModulesKdbgPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.modules2.ModulesKdbg', description='Walk PsLoadedModuleList from KDBG - the real kernel driver list.', category='module', os_filter='windows', tags=['modules', 'drivers', 'kdbg'], timeout_sec=60.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        from volscope.windows.kdbg import KdbgEngine
        eng = KdbgEngine(self.parser)
        ctx = eng.locate()
        if ctx is None or not ctx.ps_loaded_module_list_va:
            result.error = 'KDBG/PsLoadedModuleList not found'
            return result
        mods = eng.walk_modules()
        result.columns = ['Base', 'Size', 'Name', 'FullPath']
        for m in mods:
            result.rows.append([hex(m.base), m.size, m.name, m.full_path])
        result.metadata['module_count'] = len(mods)
        return result

@register_plugin
class PcapAnalyzePlugin(PluginBase):
    metadata = PluginMetadata(name='network.pcap.PcapAnalyst', description='Pure-Python PCAP/PCAPNG parser: stream reassembly, HTTP carve, beaconing, DNS entropy.', category='network', os_filter=None, tags=['pcap', 'c2', 'dns'], timeout_sec=180.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        pcap_path = result.metadata.get('pcap_path') or result.dump_path
        from volscope.network.detector import NetworkDetector
        try:
            report = NetworkDetector().full_report(pcap_path)
        except Exception as e:
            result.error = f'Failed to analyze PCAP: {e}'
            return result
        result.columns = ['Type', 'Detail']
        for b in report.get('beacons', []):
            result.rows.append(['C2_Beacon', f"{b['src']} -> {b['dst']} packets={b['packets']} jitter={b['jitter_ratio']}"])
        for d in report.get('dns_anomalies', []):
            result.rows.append(['DNS_Anomaly', f"{d['domain']} entropy={d['entropy']}"])
        for t in report.get('http_transactions', [])[:30]:
            result.rows.append(['HTTP', f"{t['method']} {t['host']}{t['uri']} status={t['status']}"])
        result.metadata['summary'] = {k: report.get(k) for k in ('pcap_info', 'flows', 'http')}
        return result

@register_plugin
class DiskTriagePlugin(PluginBase):
    metadata = PluginMetadata(name='disk.triage.DiskTriage', description='NTFS disk triage: MFT, hive/Prefetch/event log extraction, persistence detection.', category='disk', os_filter=None, tags=['ntfs', 'mft', 'artifacts'], timeout_sec=600.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        image_path = result.metadata.get('image_path') or result.dump_path
        from volscope.disk.ntfs import NtfsImage, find_partitions
        from volscope.disk.artifacts import DiskArtifactsTriage
        try:
            img = NtfsImage(image_path)
        except Exception as e:
            result.error = f'Failed to read disk image: {e}'
            return result
        result.columns = ['Field', 'Value']
        try:
            img._load_mft_data()
        except Exception as e:
            result.error = f'MFT parse error: {e}'
            return result
        result.rows.append(['Records', len(img.records)])
        result.rows.append(['Partition', f'{img.part.fs_type} @ {img.part.boot_offset:#x}'])
        import tempfile
        triage = DiskArtifactsTriage(img, tempfile.mkdtemp(prefix='volscope_disk_'))
        out = triage.run(max_prefetch=40)
        for h, p in out.get('hives', {}).items():
            result.rows.append([f'Hive {h}', p])
        result.rows.append(['Prefetch parsed', out.get('prefetch_count', 0)])
        reg = triage.registry_triage()
        for rk in reg.get('run_keys', []):
            result.rows.append(['RunKey', f"{rk['name']} = {rk['value'][:80]}"])
        for s in reg.get('services_suspicious', [])[:10]:
            result.rows.append(['SuspiciousService', f"{s['service']}: {s['imagepath'][:60]}"])
        result.rows.append(['ComputerName', reg.get('computer_name', '')])
        result.rows.append(['UserAccounts', ', '.join(reg.get('user_accounts', [])[:20])])
        result.metadata['registry'] = reg
        return result
__all__ = ['PsListKdbgPlugin', 'PsXviewPlugin', 'MalfindVadPlugin', 'C2ScanPlugin', 'LangDetectPlugin', 'HiveListPlugin', 'ModulesKdbgPlugin', 'PcapAnalyzePlugin', 'DiskTriagePlugin']
