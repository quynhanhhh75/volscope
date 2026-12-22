import pytest
import sys
import json
from pathlib import Path
SAMPLE_DUMP = Path(__file__).parent.parent / 'samples' / 'win10_19041_test.raw'

def _ensure_sample_dump():
    if SAMPLE_DUMP.exists():
        return SAMPLE_DUMP
    gen_script = Path(__file__).parent.parent / 'scripts' / 'generate_win10_dump.py'
    import subprocess
    subprocess.check_call([sys.executable, str(gen_script), str(SAMPLE_DUMP)])
    return SAMPLE_DUMP

@pytest.fixture(scope='session')
def sample_dump():
    return _ensure_sample_dump()

def test_import_version():
    import volscope
    assert volscope.__version__ == '1.0.0'
    assert volscope.__version__

def test_vol_scope_facade(sample_dump):
    from volscope import VolScope
    vs = VolScope(output_dir='/tmp/volscope_test')
    assert vs is not None
    assert vs.registry is not None
    assert vs.detector is not None
    assert vs.timeline is not None
    assert vs.differ is not None
    assert vs.reporter is not None
    assert vs.siem is not None
    assert vs.pipeline is not None

def test_parser_open(sample_dump):
    from volscope.parser import open_parser
    parser = open_parser(str(sample_dump))
    assert parser.info.size > 100 * 1024 * 1024
    assert parser.info.format == 'raw'
    parser.close()

def test_kusd_detection(sample_dump):
    from volscope.parser import open_parser
    from volscope.windows.runner import WindowsPluginRunner
    parser = open_parser(str(sample_dump))
    try:
        runner = WindowsPluginRunner(parser)
        kusd = runner.detect_kusd()
        assert kusd is not None
        assert kusd.nt_major == 10
        assert kusd.nt_minor == 0
        assert kusd.build_number == 19041
        assert kusd.system_root == 'C:\\Windows'
        assert 'Windows 10' in kusd.windows_version
    finally:
        parser.close()

def test_dtb_detection(sample_dump):
    from volscope.parser import open_parser
    from volscope.windows.runner import WindowsPluginRunner
    parser = open_parser(str(sample_dump))
    try:
        runner = WindowsPluginRunner(parser)
        runner.detect_kusd()
        dtb = runner.find_dtb()
        assert dtb != 0, 'DTB not found'
    finally:
        parser.close()

def test_vat_translate_kusd(sample_dump):
    from volscope.parser import open_parser
    from volscope.windows.runner import WindowsPluginRunner
    parser = open_parser(str(sample_dump))
    try:
        runner = WindowsPluginRunner(parser)
        runner.detect_kusd()
        vat = runner.get_vat()
        assert vat is not None
        tr = vat.translate(18446734727860715520)
        assert tr.valid
        sr = vat.read_wstring_virt(18446734727860715520 + 48, 260)
        assert sr.startswith('C:\\')
    finally:
        parser.close()

def test_eprocess_scan(sample_dump):
    from volscope.parser import open_parser
    from volscope.windows.runner import WindowsPluginRunner
    parser = open_parser(str(sample_dump))
    try:
        runner = WindowsPluginRunner(parser)
        runner.detect_kusd()
        procs = runner.find_eprocess_list()
        assert len(procs) >= 20
        names = {p.name for p in procs}
        assert 'System' in names
        assert 'smss.exe' in names
        assert 'csrss.exe' in names
        assert 'svchost.exe' in names
        for p in procs:
            assert 0 <= p.pid <= 65535
    finally:
        parser.close()

def test_process_modules(sample_dump):
    from volscope.parser import open_parser
    from volscope.windows.runner import WindowsPluginRunner
    parser = open_parser(str(sample_dump))
    try:
        runner = WindowsPluginRunner(parser)
        runner.detect_kusd()
        procs = runner.find_eprocess_list()
        explorer = next((p for p in procs if p.name == 'explorer.exe'), None)
        assert explorer is not None
        modules = runner.get_process_modules(explorer)
        assert len(modules) >= 4
        module_names = {m.name.lower() for m in modules}
        assert 'ntdll.dll' in module_names
        assert 'kernel32.dll' in module_names
    finally:
        parser.close()

def test_process_image_path(sample_dump):
    from volscope.parser import open_parser
    from volscope.windows.runner import WindowsPluginRunner
    parser = open_parser(str(sample_dump))
    try:
        runner = WindowsPluginRunner(parser)
        runner.detect_kusd()
        procs = runner.find_eprocess_list()
        explorer = next((p for p in procs if p.name == 'explorer.exe'), None)
        assert explorer is not None
        ip, cl = runner.get_process_image_path(explorer)
        assert 'explorer.exe' in ip
        assert 'explorer.exe' in cl
    finally:
        parser.close()

def test_plugin_pslist(sample_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.pslist.PsList', str(sample_dump))
    assert r.error is None
    assert len(r.rows) >= 20
    assert 'Name' in r.columns
    assert 'PID' in r.columns

def test_plugin_netscan(sample_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.netscan.NetScan', str(sample_dump))
    assert r.error is None
    assert len(r.rows) >= 3
    ports = [row[5] for row in r.rows if len(row) > 5]
    assert 4444 in ports, 'Should detect malware C2 on port 4444'

def test_plugin_malfind(sample_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.malfind.Malfind', str(sample_dump))
    assert r.error is None
    assert len(r.rows) >= 1
    found_malware = any(('malware.exe' in str(row) for row in r.rows))
    assert found_malware

def test_detect_os(sample_dump):
    from volscope import VolScope
    vs = VolScope()
    info = vs.detect_os(str(sample_dump))
    assert info['os'] == 'windows'
    assert info['detection_method'] in ('KUSER_SHARED_DATA', 'EPROCESS_scan')
    assert info['confidence'] > 0.5

def test_pipeline_end_to_end(sample_dump, tmp_path):
    from volscope import VolScope
    from volscope.pipeline import PipelineConfig
    vs = VolScope(output_dir=str(tmp_path))
    summary = vs.run_pipeline(str(sample_dump), case_name='test-e2e', config=PipelineConfig(case_name='test-e2e', output_dir=str(tmp_path), generate_html=True, generate_pdf=False, build_timeline=True))
    assert summary['os_info']['os'] == 'windows'
    assert len(summary['plugins_run']) >= 5
    case_dir = Path(summary['case_dir'])
    assert (case_dir / 'report.html').exists()
    assert (case_dir / 'timeline.csv').exists()
    assert (case_dir / 'os_info.json').exists()

def test_siem_export_file(tmp_path):
    from volscope.siem import SIEMExporter, SIEMConfig
    out = tmp_path / 'events.jsonl'
    cfg = SIEMConfig(mode='file', output_path=str(out), case_name='test')
    exporter = SIEMExporter(cfg)
    events = [{'event_type': 'process_create', 'timestamp': '2024-01-15T10:00:00Z', 'source': 'test.exe'}, {'event_type': 'memory_injection', 'timestamp': '2024-01-15T10:01:00Z', 'source': 'evil.exe'}]
    result = exporter.export_events(events)
    assert result['exported'] == 2
    lines = out.read_text(encoding='utf-8').strip().split('\n')
    assert len(lines) == 2
    parsed = json.loads(lines[0])
    assert parsed['case'] == 'test'
    assert parsed['tool'] == 'volscope'

def test_diff(sample_dump, tmp_path):
    from volscope import VolScope
    vs = VolScope()
    import shutil
    baseline = tmp_path / 'baseline.raw'
    infected = tmp_path / 'infected.raw'
    shutil.copy(str(sample_dump), str(baseline))
    shutil.copy(str(sample_dump), str(infected))
    with open(infected, 'r+b') as f:
        f.seek(16818176 + 1080)
        f.write(b"\x0f'")
    result = vs.diff(str(baseline), str(infected))
    assert 'by_plugin' in result
    pslist_diff = result['by_plugin']['windows.pslist.PsList']
    assert pslist_diff['stats']['added'] >= 1
    assert pslist_diff['stats']['removed'] >= 1
