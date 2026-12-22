import sys
import json
import pytest
import subprocess
from pathlib import Path
RDMP_KERNEL_DUMP = Path(__file__).parent.parent / 'samples' / 'win10_19041_rdmp_kernel.dmp'
RDMP_COMPLETE_DUMP = Path(__file__).parent.parent / 'samples' / 'win10_19041_rdmp_complete.dmp'

def _ensure_rdmp_dumps():
    if not RDMP_KERNEL_DUMP.exists() or not RDMP_COMPLETE_DUMP.exists():
        gen_script = Path(__file__).parent.parent / 'scripts' / 'generate_rdmp_dump.py'
        subprocess.check_call([sys.executable, str(gen_script), str(RDMP_KERNEL_DUMP), str(RDMP_COMPLETE_DUMP)])
    return (RDMP_KERNEL_DUMP, RDMP_COMPLETE_DUMP)

@pytest.fixture(scope='session')
def rdmp_dumps():
    return _ensure_rdmp_dumps()

@pytest.fixture(scope='session')
def rdmp_kernel_dump(rdmp_dumps):
    return rdmp_dumps[0]

@pytest.fixture(scope='session')
def rdmp_complete_dump(rdmp_dumps):
    return rdmp_dumps[1]

def test_rdmp_kernel_dump_exists(rdmp_kernel_dump):
    assert rdmp_kernel_dump.exists()
    assert rdmp_kernel_dump.stat().st_size > 0

def test_rdmp_kernel_dump_type(rdmp_kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser, DUMP_TYPE_KERNEL_MEMORY
    p = KernelDumpParser(str(rdmp_kernel_dump))
    assert p.header.dump_type == DUMP_TYPE_KERNEL_MEMORY
    assert p.header.dump_type_name == 'KernelMemoryDump'
    p.close()

def test_rdmp_kernel_header(rdmp_kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser, RDMP_MARKER, RDMP_SIGNATURE, RDMP_VALID_DUMP
    p = KernelDumpParser(str(rdmp_kernel_dump))
    assert p.header.rdmp_header is not None
    rh = p.header.rdmp_header
    assert rh.marker == RDMP_MARKER
    assert rh.signature == RDMP_SIGNATURE
    assert rh.valid_dump == RDMP_VALID_DUMP
    assert rh.is_valid
    assert rh.total_pages == 65536
    assert rh.pages_present > 0
    p.close()

def test_rdmp_complete_dump_type(rdmp_complete_dump):
    from volscope.parser.kernel_dump import KernelDumpParser, DUMP_TYPE_COMPLETE
    p = KernelDumpParser(str(rdmp_complete_dump))
    assert p.header.dump_type == DUMP_TYPE_COMPLETE
    assert p.header.dump_type_name == 'CompleteMemoryDump'
    p.close()

def test_rdmp_complete_header(rdmp_complete_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(rdmp_complete_dump))
    rh = p.header.rdmp_header
    assert rh is not None
    assert rh.is_valid
    assert rh.total_pages == 65536
    p.close()

def test_rdmp_kernel_read_kusd(rdmp_kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(rdmp_kernel_dump))
    sr = p.read_physical(262144 + 48, 12).decode('utf-16-le', errors='replace').rstrip('\x00')
    assert sr.startswith('C:\\'), f'Expected KUSD, got: {sr!r}'
    p.close()

def test_rdmp_complete_read_kusd(rdmp_complete_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(rdmp_complete_dump))
    sr = p.read_physical(262144 + 48, 12).decode('utf-16-le', errors='replace').rstrip('\x00')
    assert sr.startswith('C:\\')
    p.close()

def test_rdmp_kddebugger_data(rdmp_kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    p = KernelDumpParser(str(rdmp_kernel_dump))
    kdblock = p.parse_kd_debugger_data()
    assert kdblock is not None
    assert kdblock.is_present
    # Win8+ layout: 'KDBG' magic at 0, encoded pointers at 0x10/0x18
    assert kdblock.raw_bytes[:4] == b'KDBG'
    assert kdblock.kern_base == int.from_bytes(kdblock.raw_bytes[:8], 'little')
    assert kdblock.ps_active_process_head != 0
    p.close()

def test_rdmp_kddebugger_data_decoded(rdmp_kernel_dump):
    """Win8+ KiWaitNever/Always decoding: encoded pointers decode to kernel VAs."""
    from volscope.parser import open_parser
    from volscope.windows.kdbg_decrypt import KdbgDecoder
    p = open_parser(str(rdmp_kernel_dump))
    rep = KdbgDecoder(p).decode()
    assert rep is not None
    assert rep.source == 'encoded'
    assert rep.ki_wait_never == 19088743
    assert rep.ki_wait_always == 2305843009213693951
    assert rep.pointers['PsActiveProcessHead'] == 0xfffff80001001000
    assert rep.pointers['PsLoadedModuleList'] == 0xfffff80004000000
    p.close()

def test_rdmp_kdbg_engine_locate_encoded(rdmp_kernel_dump):
    """KdbgEngine.locate() decodes the encoded KDBG and finds the process head."""
    from volscope.parser import open_parser
    from volscope.windows.kdbg import KdbgEngine
    p = open_parser(str(rdmp_kernel_dump))
    ctx = KdbgEngine(p).locate()
    assert ctx is not None
    assert ctx.arch == 'x64'
    assert ctx.encoded is True
    assert ctx.build_number == 19041
    assert ctx.ps_active_process_head_va == 0xfffff80001001000
    p.close()

def test_loadedmodules_walk_real(rdmp_kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.loadedmodules.LoadedModules', str(rdmp_kernel_dump))
    assert r.error is None
    assert len(r.rows) == 5, f'Expected 5 modules, got {len(r.rows)}: {r.rows}'
    names = [row[2] for row in r.rows]
    assert 'ntoskrnl.exe' in names
    assert 'hal.dll' in names
    assert 'ntfs.sys' in names
    assert 'win32k.sys' in names
    assert 'tcpip.sys' in names
    sizes = {row[2]: int(row[1]) for row in r.rows}
    assert sizes['ntoskrnl.exe'] == 1048576
    assert sizes['hal.dll'] == 393216

def test_loadedmodules_walk_complete(rdmp_complete_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.loadedmodules.LoadedModules', str(rdmp_complete_dump))
    assert r.error is None
    assert len(r.rows) == 5
    names = [row[2] for row in r.rows]
    assert 'ntoskrnl.exe' in names

def test_loadedmodules_metadata(rdmp_kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.loadedmodules.LoadedModules', str(rdmp_kernel_dump))
    assert r.error is None
    assert 'ps_loaded_module_list' in r.metadata
    assert r.metadata['modules_count'] == 5
    # Win8+ KDBG decodes the list pointer to a kernel VA; the walk resolves it
    # to physical via the KSEG delta fallback.
    assert r.metadata['walk_method'].startswith('physical')

def test_loadedmodules_fullpath(rdmp_kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.loadedmodules.LoadedModules', str(rdmp_kernel_dump))
    assert r.error is None
    for row in r.rows:
        if row[2] == 'ntoskrnl.exe':
            assert 'C:\\Windows\\System32\\ntoskrnl.exe' in row[3]
            return
    assert False, 'ntoskrnl.exe not found in modules'

def test_kdnotpresent_plugin(rdmp_kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.kdnotpresent.KdNotPresent', str(rdmp_kernel_dump))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert 'KdDebuggerEnabled' in fields
    assert 'KdDebuggerNotPresent' in fields
    assert 'KdpDebugStateSelect (approx)' in fields
    assert fields['KdDebuggerEnabled'] == 'True'
    assert fields['KdDebuggerNotPresent'] == 'False'
    assert 'Set' in fields.get('KdDebuggerEnabled bit (0x1)', '')

def test_kdnotpresent_metadata(rdmp_kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.kdnotpresent.KdNotPresent', str(rdmp_kernel_dump))
    assert r.error is None
    assert 'kd_debugger_not_present' in r.metadata
    assert 'kd_debugger_enabled' in r.metadata
    assert 'kdp_debug_state_select' in r.metadata
    assert r.metadata['kd_debugger_not_present'] is False
    assert r.metadata['kd_debugger_enabled'] is True

def test_kdnotpresent_complete(rdmp_complete_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.kdnotpresent.KdNotPresent', str(rdmp_complete_dump))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert fields['KdDebuggerEnabled'] == 'True'

def test_windbg_integration_init(rdmp_kernel_dump):
    from volscope.integrations.windbg import WinDbgIntegration
    integration = WinDbgIntegration(str(rdmp_kernel_dump))
    c = integration.config
    assert c.crash_rip == 18446735277616529664
    assert c.bugcheck_code == 123
    # Win8+ KDBG: offset 0 is the 'KDBG' magic, not KernBase
    assert c.kern_base == 0x4742444b
    integration.close()

def test_windbg_powershell_script(rdmp_kernel_dump, tmp_path):
    from volscope.integrations.windbg import WinDbgIntegration
    integration = WinDbgIntegration(str(rdmp_kernel_dump))
    integration.config.output_dir = str(tmp_path)
    script_path = integration.generate_powershell_script()
    assert Path(script_path).exists()
    content = Path(script_path).read_text()
    assert 'WinDbg Auto-Launch Script' in content
    assert '0xFFFFF80000000100' in content
    assert '0x7B' in content
    # Win8+ KDBG: KernBase field reads the 'KDBG' magic (0x4742444b)
    assert '0x4742444B' in content
    assert 'cdb.exe' in content
    integration.close()

def test_windbg_batch_script(rdmp_kernel_dump, tmp_path):
    from volscope.integrations.windbg import WinDbgIntegration
    integration = WinDbgIntegration(str(rdmp_kernel_dump))
    integration.config.output_dir = str(tmp_path)
    script_path = integration.generate_batch_script()
    assert Path(script_path).exists()
    content = Path(script_path).read_text()
    assert 'REM WinDbg Auto-Launch Script' in content
    assert '0xFFFFF80000000100' in content
    integration.close()

def test_windbg_python_script(rdmp_kernel_dump, tmp_path):
    from volscope.integrations.windbg import WinDbgIntegration
    integration = WinDbgIntegration(str(rdmp_kernel_dump))
    integration.config.output_dir = str(tmp_path)
    script_path = integration.generate_python_script()
    assert Path(script_path).exists()
    config_path = tmp_path / 'volscope_config.json'
    assert config_path.exists()
    config = json.loads(config_path.read_text())
    assert config['crash_rip'] == '0xfffff80000000100'
    assert config['bugcheck_code'] == '0x7B'
    integration.close()

def test_windbg_workspace_commands(rdmp_kernel_dump, tmp_path):
    from volscope.integrations.windbg import WinDbgIntegration
    integration = WinDbgIntegration(str(rdmp_kernel_dump))
    integration.config.output_dir = str(tmp_path)
    script_path = integration.generate_windbg_workspace()
    assert Path(script_path).exists()
    content = Path(script_path).read_text()
    assert '.sympath' in content
    assert '.reload /f' in content
    assert '!analyze -v' in content
    assert '0xfffff80000000000' in content
    integration.close()

def test_windbg_all_scripts(rdmp_kernel_dump, tmp_path):
    from volscope.integrations.windbg import WinDbgIntegration
    integration = WinDbgIntegration(str(rdmp_kernel_dump))
    integration.config.output_dir = str(tmp_path)
    scripts = integration.generate_all_scripts()
    assert len(scripts) == 4
    assert 'powershell' in scripts
    assert 'batch' in scripts
    assert 'python' in scripts
    assert 'workspace' in scripts
    for path in scripts.values():
        assert Path(path).exists()
    integration.close()

def test_cli_kdbg_rdmp_kernel(rdmp_kernel_dump):
    result = subprocess.run([sys.executable, '-m', 'volscope', 'kdbg', str(rdmp_kernel_dump)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0
    assert 'KernelMemoryDump' in result.stdout
    assert 'KernBase' in result.stdout
    assert 'ntoskrnl.exe' in result.stdout
    assert 'KdDebuggerNotPresent' in result.stdout

def test_cli_kdbg_rdmp_complete(rdmp_complete_dump):
    result = subprocess.run([sys.executable, '-m', 'volscope', 'kdbg', str(rdmp_complete_dump)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0
    assert 'CompleteMemoryDump' in result.stdout
    assert 'KdDebuggerEnabled' in result.stdout
    assert 'KdDebuggerNotPresent' in result.stdout

def test_cli_windbg(rdmp_kernel_dump, tmp_path):
    result = subprocess.run([sys.executable, '-m', 'volscope', 'windbg', str(rdmp_kernel_dump), '-o', str(tmp_path)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0
    assert 'VolScope WinDbg Integration' in result.stdout
    assert 'Crash RIP' in result.stdout
    assert 'powershell' in result.stdout
    assert 'batch' in result.stdout
    assert (tmp_path / 'analyze_dump.ps1').exists()
    assert (tmp_path / 'analyze_dump.bat').exists()
    assert (tmp_path / 'analyze_dump.py').exists()
    assert (tmp_path / 'volscope_workspace.txt').exists()

def test_cli_dump_info_rdmp(rdmp_kernel_dump):
    result = subprocess.run([sys.executable, '-m', 'volscope', 'dump-info', str(rdmp_kernel_dump)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0
    assert 'windows-kernel-dump' in result.stdout
    assert 'KernelMemoryDump' in result.stdout

def test_pipeline_rdmp_kernel(rdmp_kernel_dump, tmp_path):
    from volscope import VolScope
    from volscope.pipeline import PipelineConfig
    vs = VolScope(output_dir=str(tmp_path))
    summary = vs.run_pipeline(str(rdmp_kernel_dump), case_name='rdmp-kernel-e2e', config=PipelineConfig(case_name='rdmp-kernel-e2e', output_dir=str(tmp_path), generate_html=True, generate_pdf=False, build_timeline=False))
    assert summary['os_info']['os'] == 'windows'
    assert len(summary['plugins_run']) >= 15
    case_dir = Path(summary['case_dir'])
    assert (case_dir / 'report.html').exists()
    plugin_dir = case_dir / 'plugins'
    assert (plugin_dir / 'windows.kdnotpresent.KdNotPresent.json').exists()
    assert (plugin_dir / 'windows.loadedmodules.LoadedModules.json').exists()
    lm_result = json.loads((plugin_dir / 'windows.loadedmodules.LoadedModules.json').read_text())
    assert len(lm_result['rows']) == 5

def test_pipeline_rdmp_complete(rdmp_complete_dump, tmp_path):
    from volscope import VolScope
    from volscope.pipeline import PipelineConfig
    vs = VolScope(output_dir=str(tmp_path))
    summary = vs.run_pipeline(str(rdmp_complete_dump), case_name='rdmp-complete-e2e', config=PipelineConfig(case_name='rdmp-complete-e2e', output_dir=str(tmp_path), generate_html=True, generate_pdf=False, build_timeline=False))
    assert summary['os_info']['os'] == 'windows'
    assert len(summary['plugins_run']) >= 15

def test_create_real_windbg_dump_script_exists():
    script_path = Path(__file__).parent.parent / 'scripts' / 'create_real_windbg_dump.ps1'
    assert script_path.exists()
    content = script_path.read_text()
    assert content.startswith('<#')
    assert 'Full' in content
    assert 'BMP' in content
    assert 'KernelMemory' in content
    assert 'Complete' in content
    assert 'cdb.exe' in content
    assert 'WinDbg' in content or 'cdb' in content
    assert 'volscope dump-info' in content
    assert 'volscope kdbg' in content
