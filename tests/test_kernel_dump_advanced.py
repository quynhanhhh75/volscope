import sys
import pytest
from pathlib import Path
KERNEL_DUMP = Path(__file__).parent.parent / 'samples' / 'win10_19041_kernel.dmp'
BMP_DUMP = Path(__file__).parent.parent / 'samples' / 'win10_19041_bmp.dmp'

def _ensure_dumps():
    if not KERNEL_DUMP.exists() or not BMP_DUMP.exists():
        gen_script = Path(__file__).parent.parent / 'scripts' / 'generate_kernel_dump.py'
        import subprocess
        subprocess.check_call([sys.executable, str(gen_script), str(KERNEL_DUMP), str(BMP_DUMP)])
    return (KERNEL_DUMP, BMP_DUMP)

@pytest.fixture(scope='session')
def dumps():
    return _ensure_dumps()

@pytest.fixture(scope='session')
def kernel_dump(dumps):
    return dumps[0]

@pytest.fixture(scope='session')
def bmp_dump(dumps):
    return dumps[1]

def test_bmp_dump_exists(bmp_dump):
    assert bmp_dump.exists()
    assert bmp_dump.stat().st_size > 0

def test_bmp_parser_header(bmp_dump):
    from volscope.parser.kernel_dump import KernelDumpParser, DUMP_TYPE_BMP, BMP_SIGNATURE_SDMP, BMP_VALID_DUMP
    p = KernelDumpParser(str(bmp_dump))
    assert p.header is not None
    assert p.header.dump_type == DUMP_TYPE_BMP
    assert p.header.dump_type_name == 'BMPDump'
    assert p.header.bmp_header is not None
    assert p.header.bmp_header.signature == BMP_SIGNATURE_SDMP
    assert p.header.bmp_header.valid_dump == BMP_VALID_DUMP
    assert p.header.bmp_header.is_valid
    p.close()

def test_bmp_parser_pages(bmp_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(bmp_dump))
    assert len(p._bmp_pages_present) == 37
    assert p._bmp_bitmap is not None
    assert len(p._bmp_bitmap) > 0
    p.close()

def test_bmp_read_kusd(bmp_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(bmp_dump))
    sr = p.read_physical(262144 + 48, 12).decode('utf-16-le', errors='replace').rstrip('\x00')
    assert sr.startswith('C:\\'), f'Expected KUSD NtSystemRoot, got: {sr!r}'
    p.close()

def test_bmp_read_eprocess(bmp_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(bmp_dump))
    name = p.read_physical(16777216 + 1448, 15)
    assert name.startswith(b'System'), f"Expected 'System', got: {name!r}"
    p.close()

def test_bmp_read_missing_page_zeros(bmp_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(bmp_dump))
    data = p.read_physical(83886080, 16)
    assert all((b == 0 for b in data)), f'Expected zeros for missing page, got: {data.hex()}'
    p.close()

def test_bmp_kddebugger_data(bmp_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(bmp_dump))
    kdblock = p.parse_kd_debugger_data()
    assert kdblock is not None
    assert kdblock.is_present
    assert kdblock.kern_base == 18446735277616529408
    assert kdblock.ps_active_process_count == 27
    assert kdblock.size_of_eprocess == 2368
    p.close()

def test_full_vs_bmp_same_eprocess(kernel_dump, bmp_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p1 = KernelDumpParser(str(kernel_dump))
    p2 = KernelDumpParser(str(bmp_dump))
    name1 = p1.read_physical(16777216 + 1448, 15)
    name2 = p2.read_physical(16777216 + 1448, 15)
    assert name1 == name2
    p1.close()
    p2.close()

def test_kddebugger_data_parse(kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(kernel_dump))
    kdblock = p.parse_kd_debugger_data()
    assert kdblock is not None
    assert kdblock.is_present
    assert kdblock.kern_base == 18446735277616529408
    assert kdblock.ps_loaded_module_list == 18446735277616594944
    assert kdblock.ps_active_process_head == 18446735277616660480
    assert kdblock.ps_loaded_module_count == 200
    assert kdblock.ps_active_process_count == 27
    assert kdblock.size_of_eprocess == 2368
    assert kdblock.size_of_ethread == 2056
    assert kdblock.size_of_peb == 4096
    assert kdblock.size_of_teb == 4096
    p.close()

def test_kddebugger_data_raw_bytes(kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(kernel_dump))
    kdblock = p.parse_kd_debugger_data()
    assert kdblock is not None
    assert len(kdblock.raw_bytes) == 512
    p.close()

def test_is_kd_debugger_enabled_true(kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(kernel_dump))
    assert p.is_kd_debugger_enabled() is True
    p.close()

def test_is_kd_debugger_enabled_bmp(bmp_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(bmp_dump))
    assert p.is_kd_debugger_enabled() is True
    p.close()

def test_kd_secondary_version(kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(kernel_dump))
    assert p.header.kd_secondary_version == 1
    p.close()

def test_plugin_kddebugger(kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.kddebugger.KdDebugger', str(kernel_dump))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert 'KernBase' in fields
    assert '0xfffff80000000000' in fields['KernBase'].lower()
    assert 'PsLoadedModuleCount' in fields
    assert 'SizeOfEPROCESS' in fields

def test_plugin_debugport_enabled(kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.debugport.DebugPort', str(kernel_dump))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert fields['KdDebuggerEnabled'] == 'True'
    assert fields['KDDEBUGGER_DATA64.Present'] == 'True'
    assert fields['KernBaseValid'] == 'True'
    assert 'was enabled' in fields['Explanation'].lower()

def test_plugin_debugport_bmp(bmp_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.debugport.DebugPort', str(bmp_dump))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert fields['KdDebuggerEnabled'] == 'True'
    assert fields['DumpType'] == 'BMPDump'

def test_plugin_loadedmodules_runs(kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.loadedmodules.LoadedModules', str(kernel_dump))
    assert r.error is None
    assert 'Base' in r.columns
    assert 'Name' in r.columns

def test_cli_kdbg_full_dump(kernel_dump):
    import subprocess
    result = subprocess.run([sys.executable, '-m', 'volscope', 'kdbg', str(kernel_dump)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0
    assert 'windows.kddebugger.KdDebugger' in result.stdout
    assert 'windows.debugport.DebugPort' in result.stdout
    assert 'windows.loadedmodules.LoadedModules' in result.stdout
    assert 'KernBase' in result.stdout
    assert 'KdDebuggerEnabled' in result.stdout
    assert 'True' in result.stdout
    assert 'INACCESSIBLE_BOOT_DEVICE' in result.stdout

def test_cli_kdbg_bmp_dump(bmp_dump):
    import subprocess
    result = subprocess.run([sys.executable, '-m', 'volscope', 'kdbg', str(bmp_dump)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0
    assert 'BMPDump' in result.stdout
    assert 'KdDebuggerEnabled' in result.stdout
    assert 'KernBase' in result.stdout

def test_cli_dump_info_bmp(bmp_dump):
    import subprocess
    result = subprocess.run([sys.executable, '-m', 'volscope', 'dump-info', str(bmp_dump)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0
    assert 'windows-kernel-dump' in result.stdout
    assert 'BMPDump' in result.stdout

def test_pipeline_bmp_dump(bmp_dump, tmp_path):
    from volscope import VolScope
    from volscope.pipeline import PipelineConfig
    vs = VolScope(output_dir=str(tmp_path))
    summary = vs.run_pipeline(str(bmp_dump), case_name='bmp-e2e', config=PipelineConfig(case_name='bmp-e2e', output_dir=str(tmp_path), generate_html=True, generate_pdf=False, build_timeline=False))
    assert summary['os_info']['os'] == 'windows'
    case_dir = Path(summary['case_dir'])
    assert (case_dir / 'report.html').exists()
    plugin_dir = case_dir / 'plugins'
    assert (plugin_dir / 'windows.kddebugger.KdDebugger.json').exists()
    assert (plugin_dir / 'windows.debugport.DebugPort.json').exists()
    import json
    kdbg_result = json.loads((plugin_dir / 'windows.kddebugger.KdDebugger.json').read_text())
    assert kdbg_result['error'] is None
    assert len(kdbg_result['rows']) > 5
