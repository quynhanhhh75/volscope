from __future__ import annotations
import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from volscope.autodetect import OSDetector
from volscope.diff import DiffEngine
from volscope.plugins import PluginRegistry
from volscope.report import ReportGenerator
from volscope.siem import SIEMConfig, SIEMExporter
from volscope.timeline import TimelineBuilder
logger = logging.getLogger('volscope.pipeline')

@dataclass
class PipelineConfig:
    case_name: str = 'case'
    output_dir: str = '/tmp/volscope'
    min_priority: str = 'low'
    skip_plugins: list[str] | None = None
    extract_plugins: list[str] | None = None
    generate_html: bool = True
    generate_pdf: bool = False
    build_timeline: bool = True
    detect_anomalies: bool = True
    siem_config: SIEMConfig | None = None
    progress_callback: Any = None

    def to_dict(self) -> dict:
        return {'case_name': self.case_name, 'output_dir': self.output_dir, 'min_priority': self.min_priority, 'generate_html': self.generate_html, 'generate_pdf': self.generate_pdf, 'build_timeline': self.build_timeline, 'detect_anomalies': self.detect_anomalies, 'siem': self.siem_config.to_dict() if self.siem_config else None}
WINDOWS_PLUGINS = ['windows.info.Info', 'windows.system_info.SystemInfo', 'windows.sessions.Sessions', 'windows.dumpinfo.DumpInfo', 'windows.pslist.PsList', 'windows.psscan.PsScan', 'windows.hidden_processes.HiddenProcesses', 'windows.handles.Handles', 'windows.tokens.Tokens', 'windows.envars.Envars', 'windows.privileges.Privileges', 'windows.callbacks.Callbacks', 'windows.vadtree.VadTree', 'windows.netscan.NetScan', 'windows.arp_cache.ArpCache', 'windows.route_table.RouteTable', 'windows.dns_cache.DnsCache', 'windows.network_shares.NetworkShares', 'windows.registry.hivelist.HiveList', 'windows.registry.userassist.UserAssist', 'windows.registry.amcache.AmCache', 'windows.scheduled_tasks.ScheduledTasks', 'windows.wmi.Wmi', 'windows.modules.Modules', 'windows.dlllist.DllList', 'windows.loadedmodules.LoadedModules', 'windows.poolscan.PoolScan', 'windows.svcscan.SvcScan', 'windows.cmdscan.CmdScan', 'windows.malfind.Malfind', 'windows.yarascan.YaraScan', 'windows.malware_family.MalwareFamily', 'windows.iocscan.IocScan', 'windows.bitlocker_keys.BitlockerKeys', 'windows.lsa_secrets.LsaSecrets', 'windows.credentials.Credentials', 'windows.browser.history.BrowserHistory', 'windows.browser.cookies.BrowserCookies', 'windows.clipboard.Clipboard', 'windows.printer.Printer', 'windows.antiforensics.AntiForensics', 'windows.threat_intel.ThreatIntel', 'windows.sigma_rules.SigmaRules', 'windows.kdbginfo.KdbgInfo', 'windows.bugcheck.BugCheck', 'windows.context.Context', 'windows.exception.Exception', 'windows.kddebugger.KdDebugger', 'windows.debugport.DebugPort', 'windows.kdnotpresent.KdNotPresent']

class DFIRPipeline:

    def __init__(self, detector: OSDetector, timeline: TimelineBuilder, reporter: ReportGenerator, siem: SIEMExporter, output_dir: str='/tmp/volscope'):
        self.detector = detector
        self.timeline = timeline
        self.reporter = reporter
        self.siem = siem
        workers = int(os.environ.get('VOLSCOPE_WORKERS', '4') or '4')
        workers = max(1, min(workers, 32))
        self.registry = PluginRegistry(max_workers=workers, use_cache=True)
        self.default_output_dir = output_dir

    def run(self, dump_path: str, case_name: str='case', config: PipelineConfig | None=None, **kwargs) -> dict:
        cfg = config or PipelineConfig(case_name=case_name, output_dir=self.default_output_dir)
        for k, v in kwargs.items():
            if hasattr(cfg, k):
                if k == 'siem_config' and isinstance(v, dict):
                    v = SIEMConfig(**v)
                setattr(cfg, k, v)
        cfg.case_name = case_name
        case_dir = Path(cfg.output_dir) / f'case_{case_name}'
        case_dir.mkdir(parents=True, exist_ok=True)
        started = datetime.now(timezone.utc)
        summary: dict[str, Any] = {'case_name': case_name, 'dump_path': str(dump_path), 'case_dir': str(case_dir), 'started_at': started.isoformat(), 'config': cfg.to_dict(), 'plugins_run': [], 'plugins_failed': [], 'errors': [], 'outputs': {}}

        def _log(msg: str):
            logger.info(msg)
            if cfg.progress_callback:
                try:
                    cfg.progress_callback(msg)
                except Exception:
                    pass
        _log('Step 1/6: Detect OS profile...')
        os_info = self.detector.detect(dump_path)
        (case_dir / 'os_info.json').write_text(json.dumps(os_info, indent=2, ensure_ascii=False, default=str))
        summary['os_info'] = os_info
        summary['outputs']['os_info'] = str(case_dir / 'os_info.json')
        _log(f"  -> OS: {os_info.get('os', 'unknown')} ({os_info.get('kernel_version', '')})")
        _log('Step 2/6: selecting plugins...')
        is_minidump = os_info.get('detection_method') == 'MiniDump signature' or os_info.get('details', {}).get('format') == 'minidump'
        if is_minidump:
            _log('  -> MiniDump detected - running user-mode + Edge/Chrome plugins')
            plugins = ['windows.dumpinfo.DumpInfo', 'minidump.info.Info', 'minidump.system_info.SystemInfo', 'minidump.misc_info.MiscInfo', 'minidump.threads.Threads', 'minidump.thread_names.ThreadNames', 'minidump.thread_stacks.ThreadStacks', 'minidump.modules.Modules', 'minidump.unloaded_modules.UnloadedModules', 'minidump.module_versions.ModuleVersions', 'minidump.handles.Handles', 'minidump.handle_types.HandleTypes', 'minidump.suspicious_handles.SuspiciousHandles', 'minidump.memory_regions.MemoryRegions', 'minidump.memory_info.MemoryInfo', 'minidump.rwx_pages.RwxPages', 'minidump.exception.Exception', 'minidump.strings.Strings', 'minidump.urls.Urls', 'minidump.embedded_pe.EmbeddedPE', 'minidump.credentials.Credentials', 'minidump.certificates.Certificates', 'minidump.tls_keys.TlsKeys', 'minidump.anti_debug.AntiDebug', 'minidump.command_line.CommandLine', 'minidump.envars.Envars', 'minidump.network_connections.NetworkConnections', 'minidump.iocscan.IocScan', 'minidump.sigma_rules.SigmaRules', 'edge.tabs.Tabs', 'edge.history.History', 'edge.extensions.Extensions', 'edge.cookies.Cookies', 'edge.v8heap.V8Heap', 'edge.js_context.JsContext']
        elif os_info.get('os') == 'windows':
            plugins = WINDOWS_PLUGINS[:]
        else:
            plugins = []
        if cfg.extract_plugins:
            plugins.extend(cfg.extract_plugins)
        if cfg.skip_plugins:
            plugins = [p for p in plugins if p not in cfg.skip_plugins]
        _log(f'  -> {len(plugins)} plugin')
        _log(f'Step 3/6: running {len(plugins)} plugin ({self.registry._max_workers} parallel workers)...')
        plugin_results: dict[str, Any] = {}
        plugins_dir = case_dir / 'plugins'
        plugins_dir.mkdir(exist_ok=True)
        from volscope.plugins import PluginResult
        completed_count = 0

        def _progress(name: str, result: PluginResult):
            nonlocal completed_count
            completed_count += 1
            status = '+' if not result.error else 'x'
            _log(f'  [{completed_count}/{len(plugins)}] {status} {name} ({result.duration_sec:.2f}s, {len(result.rows)} rows)')
        plugin_results = self.registry.run_parallel(plugins, dump_path, progress_callback=_progress, max_workers=self.registry._max_workers)
        for pname, result in plugin_results.items():
            try:
                (plugins_dir / f'{pname}.json').write_text(result.to_json(), encoding='utf-8')
                if result.error:
                    summary['plugins_failed'].append({'plugin': pname, 'error': result.error, 'timed_out': result.timed_out})
                else:
                    summary['plugins_run'].append({'plugin': pname, 'rows': len(result.rows), 'duration_sec': round(result.duration_sec, 3), 'category': result.category})
            except Exception as e:
                summary['errors'].append(f'{pname}: save failed - {e}')
        timeline_data: dict = {'entries': [], 'anomalies': [], 'total_events': 0}
        if cfg.build_timeline:
            _log('Step 4/6: Build timeline...')
            timeline_data = self.timeline.build(dump_path, output_path=str(case_dir / 'timeline.csv'))
            (case_dir / 'anomalies.json').write_text(json.dumps(timeline_data.get('anomalies', []), indent=2, ensure_ascii=False, default=str))
            summary['outputs']['timeline_csv'] = str(case_dir / 'timeline.csv')
            summary['outputs']['anomalies_json'] = str(case_dir / 'anomalies.json')
            summary['timeline'] = {'total_events': timeline_data.get('total_events', 0), 'anomalies_count': len(timeline_data.get('anomalies', []))}
            _log(f"  -> {timeline_data.get('total_events', 0)} events, {len(timeline_data.get('anomalies', []))} anomalies")
        if cfg.generate_html or cfg.generate_pdf:
            _log('Step 5/6: building report...')
            anomalies = timeline_data.get('anomalies', [])
            if cfg.generate_html:
                self.reporter.generate_html(case_name, dump_path, os_info, timeline_data, anomalies, plugin_results, output_path=str(case_dir / 'report.html'))
                summary['outputs']['report_html'] = str(case_dir / 'report.html')
            if cfg.generate_pdf:
                self.reporter.generate_pdf(case_name, dump_path, os_info, timeline_data, anomalies, plugin_results, output_path=str(case_dir / 'report.pdf'))
                summary['outputs']['report_pdf'] = str(case_dir / 'report.pdf')
        _log('Step 5.5: Export SARIF/STIX/MISP...')
        try:
            from volscope.formatters import SarifFormatter, StixFormatter, MispFormatter
            sarif = SarifFormatter()
            stix = StixFormatter(case_name=case_name)
            misp = MispFormatter(case_name=case_name)
            for result in plugin_results.values():
                if not result.error:
                    sarif.add_plugin_result(result)
                    stix.add_plugin_result(result)
                    misp.add_plugin_result(result)
            sarif_path = str(case_dir / 'results.sarif')
            stix_path = str(case_dir / 'results.stix.json')
            misp_path = str(case_dir / 'results.misp.json')
            sarif.save(sarif_path)
            stix.save(stix_path)
            misp.save(misp_path)
            summary['outputs']['sarif'] = sarif_path
            summary['outputs']['stix'] = stix_path
            summary['outputs']['misp'] = misp_path
            _log(f'  -> SARIF: {len(sarif.results)} results, STIX: {len(stix.observables)} observables, MISP: {len(misp.attributes)} attributes')
        except Exception as e:
            _log(f'  -> Multi-format export failed: {e}')
        if cfg.siem_config:
            _log('Step 6/6: Export SIEM...')
            r1 = self.siem.export_timeline(timeline_data, cfg.siem_config)
            r2 = {'exported': 0, 'failed': 0}
            if timeline_data.get('anomalies'):
                r2 = self.siem.export_anomalies(timeline_data['anomalies'], cfg.siem_config)
            summary['siem'] = {'timeline': r1, 'anomalies': r2}
        ended = datetime.now(timezone.utc)
        summary['ended_at'] = ended.isoformat()
        summary['duration_sec'] = (ended - started).total_seconds()
        (case_dir / 'summary.json').write_text(json.dumps(summary, indent=2, ensure_ascii=False, default=str))
        _log(f'Done! Results at: {case_dir}')
        return summary
__all__ = ['DFIRPipeline', 'PipelineConfig']
