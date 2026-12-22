from volscope.version import __version__, __codename__, __author__, __license__
from volscope.parser import MemoryParser, RawDumpParser
from volscope.windows import WindowsProfile, WindowsPluginRunner
from volscope.linux import LinuxProfile
from volscope.plugins import PluginRegistry, PluginResult
from volscope.autodetect import OSDetector
from volscope.timeline import TimelineBuilder
from volscope.diff import DiffEngine
from volscope.report import ReportGenerator
from volscope.siem import SIEMExporter, SIEMConfig
from volscope.pipeline import DFIRPipeline
from volscope import toolkit
from volscope import ioc_signatures

class VolScope:

    def __init__(self, output_dir: str='/tmp/volscope'):
        from pathlib import Path
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.registry = PluginRegistry()
        self.detector = OSDetector()
        self.timeline = TimelineBuilder()
        self.differ = DiffEngine()
        self.reporter = ReportGenerator()
        self.siem = SIEMExporter()
        self.pipeline = DFIRPipeline(detector=self.detector, timeline=self.timeline, reporter=self.reporter, siem=self.siem, output_dir=self.output_dir)

    def detect_os(self, dump_path: str) -> dict:
        return self.detector.detect(dump_path)

    def list_plugins(self, os_filter: str | None=None) -> dict[str, str]:
        return self.registry.list_plugins(os_filter=os_filter)

    def run_plugin(self, plugin_name: str, dump_path: str, **kwargs) -> PluginResult:
        return self.registry.run_plugin(plugin_name, dump_path, **kwargs)

    def run_pipeline(self, dump_path: str, case_name: str='case', **kwargs) -> dict:
        return self.pipeline.run(dump_path, case_name=case_name, **kwargs)

    def diff(self, baseline_dump: str, infected_dump: str) -> dict:
        return self.differ.diff(baseline_dump, infected_dump)

    def collect_soar_findings(self, dump_path: str) -> list[dict]:
        """Run the detection plugins and flatten their results into SOAR findings."""
        findings: list[dict] = []
        sources = ['windows.psxview.PsXview', 'windows.malfind2.MalfindVad', 'windows.c2scan.C2Scan', 'windows.hidden_processes.HiddenProcesses', 'windows.iocscan.IocScan', 'windows.antiforensics.AntiForensics', 'windows.malware_family.MalwareFamily']
        for name in sources:
            try:
                r = self.run_plugin(name, dump_path)
            except Exception:
                continue
            if r.error is not None:
                continue
            base = {'plugin_name': r.plugin_name, 'category': r.category, 'severity': r.severity, 'tags': r.tags, 'dump_path': r.dump_path}
            if not r.rows:
                findings.append(dict(base))
                continue
            for row in r.rows:
                f = dict(base)
                f.update({c: v for c, v in zip(r.columns, row) if v is not None})
                findings.append(f)
        return findings
__all__ = ['__version__', '__codename__', '__author__', '__license__', 'VolScope', 'MemoryParser', 'RawDumpParser', 'WindowsProfile', 'WindowsPluginRunner', 'LinuxProfile', 'PluginRegistry', 'PluginResult', 'OSDetector', 'TimelineBuilder', 'DiffEngine', 'ReportGenerator', 'DFIRPipeline', 'SIEMExporter', 'SIEMConfig', 'toolkit', 'ioc_signatures']
