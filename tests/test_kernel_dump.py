import sys
import json
import pytest
from pathlib import Path
KERNEL_DUMP = Path(__file__).parent.parent / 'samples' / 'win10_19041_kernel.dmp'

def _ensure_kernel_dump():
    if KERNEL_DUMP.exists():
        return KERNEL_DUMP
    gen_script = Path(__file__).parent.parent / 'scripts' / 'generate_kernel_dump.py'
    import subprocess
    subprocess.check_call([sys.executable, str(gen_script), str(KERNEL_DUMP)])
    return KERNEL_DUMP

@pytest.fixture(scope='session')
def kernel_dump():
    return _ensure_kernel_dump()

def test_kernel_dump_exists(kernel_dump):
    assert kernel_dump.exists()
    assert kernel_dump.stat().st_size > 8192

def test_kernel_parser_init(kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser, DUMP_HEADER_SIGNATURE, VALID_DUMP_64
    parser = KernelDumpParser(str(kernel_dump))
    assert parser.header is not None
    assert parser.header.signature == DUMP_HEADER_SIGNATURE
    assert parser.header.valid_dump == VALID_DUMP_64
    assert parser.header.is_64bit is True
    assert parser.header.dump_type == 1
    assert parser.header.machine_image_type == 34404
    parser.close()

def test_kernel_parser_dtb(kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    parser = KernelDumpParser(str(kernel_dump))
    assert parser.header.directory_table_base == 4096
    parser.close()

def test_kernel_parser_bugcheck(kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    parser = KernelDumpParser(str(kernel_dump))
    bc = parser.header.bug_check
    assert bc.code == 123
    assert bc.name == 'INACCESSIBLE_BOOT_DEVICE'
    assert len(bc.parameters) == 4
    parser.close()

def test_kernel_parser_context(kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    parser = KernelDumpParser(str(kernel_dump))
    ctx = parser.header.context_record
    assert ctx is not None
    assert ctx.rip == 18446735277616529664
    assert ctx.rax == 1099511627775
    assert ctx.rcx == 3735928559
    assert ctx.rdx == 3405691582
    assert ctx.r8 == 4660
    assert ctx.r9 == 22136
    parser.close()

def test_kernel_parser_exception(kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    parser = KernelDumpParser(str(kernel_dump))
    exc = parser.header.exception_record
    assert exc is not None
    assert exc.exception_code == 3221225622
    assert exc.name == 'STATUS_PRIVILEGED_INSTRUCTION'
    assert exc.exception_address == 18446735277616529664
    assert exc.number_parameters == 2
    parser.close()

def test_kernel_parser_physical_memory(kernel_dump):
    from volscope.parser.kernel_dump import KernelDumpParser
    parser = KernelDumpParser(str(kernel_dump))
    pmb = parser.header.physical_memory_block
    assert pmb.number_of_runs == 1
    assert pmb.number_of_pages == 65536
    assert len(pmb.runs) == 1
    run = pmb.runs[0]
    assert run.base_page == 0
    assert run.page_count == 65536
    assert run.start_phys == 0
    assert run.end_phys == 256 * 1024 * 1024
    parser.close()

def test_kernel_parser_read_physical(kernel_dump):
    from volscope.parser import open_parser
    parser = open_parser(str(kernel_dump))
    assert parser.info.format == 'dmp'
    sr = parser.read(262144 + 48, 12).decode('utf-16-le', errors='replace').rstrip('\x00')
    assert sr.startswith('C:\\')
    name = parser.read(16777216 + 1448, 15)
    assert name.startswith(b'System\x00')
    parser.close()

def test_open_parser_auto_reverse_kernel(kernel_dump):
    from volscope.parser import open_parser
    parser = open_parser(str(kernel_dump))
    assert type(parser).__name__ in ('_KernelAdapter',)
    assert parser.info.format == 'dmp'
    assert parser.info.arch == 'x64'
    parser.close()

def test_open_parser_auto_reverse_raw():
    from volscope.parser import open_parser
    raw_path = Path(__file__).parent.parent / 'samples' / 'win10_19041_test.raw'
    if not raw_path.exists():
        pytest.skip('Raw dump not generated')
    parser = open_parser(str(raw_path))
    assert parser.info.format == 'raw'
    parser.close()

def test_plugin_kdbginfo(kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.kdbginfo.KdbgInfo', str(kernel_dump))
    assert r.error is None
    assert len(r.rows) > 10
    fields = [row[0] for row in r.rows]
    assert 'Signature' in fields
    assert 'DirectoryTableBase' in fields
    assert 'BugCheckCode' in fields

def test_plugin_bugcheck(kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.bugcheck.BugCheck', str(kernel_dump))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert '0x7b' in fields.get('BugCheckCode', '')
    assert fields.get('BugCheckName') == 'INACCESSIBLE_BOOT_DEVICE'

def test_plugin_context(kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.context.Context', str(kernel_dump))
    assert r.error is None
    regs = {row[0]: row[1] for row in r.rows}
    assert 'RAX' in regs
    assert 'RIP' in regs
    assert '0xffffffffff' in regs['RAX'].lower()

def test_plugin_exception(kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.exception.Exception', str(kernel_dump))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert '0xc0000096' in fields.get('ExceptionCode', '').lower()

def test_plugin_dumpinfo_kernel(kernel_dump):
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.dumpinfo.DumpInfo', str(kernel_dump))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert 'windows-kernel-dump' in fields.get('ReverseEngineeredFormat', '')
    assert 'PAGE' in fields.get('MagicSignature', '')
    assert '0x7b' in fields.get('BugCheck', '').lower()

def test_plugin_dumpinfo_raw():
    from volscope import VolScope
    raw_path = Path(__file__).parent.parent / 'samples' / 'win10_19041_test.raw'
    if not raw_path.exists():
        pytest.skip('Raw dump not generated')
    vs = VolScope()
    r = vs.run_plugin('windows.dumpinfo.DumpInfo', str(raw_path))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert 'windows-raw-dump' in fields.get('ReverseEngineeredFormat', '') or fields.get('DetectedFormat') == 'raw'

def test_pipeline_on_kernel_dump(kernel_dump, tmp_path):
    from volscope import VolScope
    from volscope.pipeline import PipelineConfig
    vs = VolScope(output_dir=str(tmp_path))
    summary = vs.run_pipeline(str(kernel_dump), case_name='kernel-e2e', config=PipelineConfig(case_name='kernel-e2e', output_dir=str(tmp_path), generate_html=True, generate_pdf=False, build_timeline=True))
    assert summary['os_info']['os'] == 'windows'
    assert len(summary['plugins_run']) >= 13
    case_dir = Path(summary['case_dir'])
    assert (case_dir / 'report.html').exists()
    assert (case_dir / 'os_info.json').exists()
    plugin_dir = case_dir / 'plugins'
    assert (plugin_dir / 'windows.kdbginfo.KdbgInfo.json').exists()
    assert (plugin_dir / 'windows.bugcheck.BugCheck.json').exists()
    assert (plugin_dir / 'windows.context.Context.json').exists()
    assert (plugin_dir / 'windows.exception.Exception.json').exists()
    assert (plugin_dir / 'windows.dumpinfo.DumpInfo.json').exists()

def test_cli_dump_info_command(kernel_dump):
    import subprocess
    result = subprocess.run([sys.executable, '-m', 'volscope', 'dump-info', str(kernel_dump)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0
    assert 'PAGE' in result.stdout
    assert 'windows-kernel-dump' in result.stdout
    assert 'FullDump' in result.stdout

def test_cli_kdbg_command(kernel_dump):
    import subprocess
    result = subprocess.run([sys.executable, '-m', 'volscope', 'kdbg', str(kernel_dump)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0
    assert 'BugCheckCode' in result.stdout
    assert 'INACCESSIBLE_BOOT_DEVICE' in result.stdout
    assert 'RIP' in result.stdout
    assert 'STATUS_PRIVILEGED_INSTRUCTION' in result.stdout

def test_cli_read_phys_command(kernel_dump):
    import subprocess
    result = subprocess.run([sys.executable, '-m', 'volscope', 'read-phys', str(kernel_dump), '0x40030', '16'], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0
    assert '43 00 3a 00' in result.stdout

def test_dump_type_names(kernel_dump):
    from volscope.parser.kernel_dump import DUMP_TYPE_NAMES, DUMP_TYPE_FULL, DUMP_TYPE_KERNEL
    assert DUMP_TYPE_NAMES[DUMP_TYPE_FULL] == 'FullDump'
    assert DUMP_TYPE_NAMES[DUMP_TYPE_KERNEL] == 'KernelDump'
    assert DUMP_TYPE_NAMES[5] == 'BMPDump'
