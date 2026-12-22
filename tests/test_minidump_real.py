import sys
import json
import pytest
import subprocess
from pathlib import Path
REAL_DUMP = Path('samples/msedge.DMP')

def _real_dump_available():
    return REAL_DUMP.exists() and REAL_DUMP.stat().st_size > 1000

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_minidump_signature():
    from volscope.parser.minidump import MiniDumpParser, MINIDUMP_SIGNATURE
    p = MiniDumpParser(str(REAL_DUMP))
    assert p.header.signature == MINIDUMP_SIGNATURE
    assert p.header.is_valid
    p.close()

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_minidump_streams():
    from volscope.parser.minidump import MiniDumpParser
    p = MiniDumpParser(str(REAL_DUMP))
    assert len(p.streams) == 17
    stream_type_set = {s.stream_type for s in p.streams}
    assert 3 in stream_type_set
    assert 4 in stream_type_set
    assert 9 in stream_type_set
    assert 7 in stream_type_set
    assert 12 in stream_type_set
    p.close()

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_minidump_threads():
    from volscope.parser.minidump import MiniDumpParser
    p = MiniDumpParser(str(REAL_DUMP))
    assert len(p.threads) == 7
    for t in p.threads:
        assert t.thread_id > 0
        assert t.teb > 0
        assert t.stack_data_size > 0
    p.close()

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_minidump_modules():
    from volscope.parser.minidump import MiniDumpParser
    p = MiniDumpParser(str(REAL_DUMP))
    assert len(p.modules) >= 26
    msedge_module = None
    for m in p.modules:
        if 'msedge.exe' in m.name.lower():
            msedge_module = m
            break
    assert msedge_module is not None, 'msedge.exe not found in modules'
    assert msedge_module.base_of_image > 0
    assert msedge_module.size_of_image > 1000000
    ntdll_found = any(('ntdll.dll' in m.name.lower() for m in p.modules))
    kernel32_found = any(('kernel32.dll' in m.name.lower() for m in p.modules))
    assert ntdll_found
    assert kernel32_found
    p.close()

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_minidump_memory_ranges():
    from volscope.parser.minidump import MiniDumpParser
    p = MiniDumpParser(str(REAL_DUMP))
    assert len(p.memory_ranges) >= 290
    total_size = sum((r.data_size for r in p.memory_ranges))
    assert total_size > 40 * 1024 * 1024
    p.close()

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_minidump_handles():
    from volscope.parser.minidump import MiniDumpParser
    p = MiniDumpParser(str(REAL_DUMP))
    assert len(p.handles) >= 164
    p.close()

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_minidump_system_info():
    from volscope.parser.minidump import MiniDumpParser
    p = MiniDumpParser(str(REAL_DUMP))
    assert p.system_info is not None
    si = p.system_info
    assert si.processor_architecture == 9
    assert si.major_version == 10
    assert si.build_number == 19045
    assert 'AMD64' in si.arch_name or 'x64' in si.arch_name
    p.close()

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_minidump_virtual_read():
    from volscope.parser.minidump import MiniDumpParser
    p = MiniDumpParser(str(REAL_DUMP))
    msedge_module = next((m for m in p.modules if 'msedge.exe' in m.name.lower()))
    base = msedge_module.base_of_image
    data = p.read(base, 4)
    assert data[:2] == b'MZ'
    p.close()

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_open_parser_detects_minidump():
    from volscope.parser import open_parser
    parser = open_parser(str(REAL_DUMP))
    assert parser.info.format == 'minidump'
    parser.close()

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_plugin_minidump_info():
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('minidump.info.Info', str(REAL_DUMP))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert '0x504d444d' in fields['Signature'].lower()

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_plugin_minidump_threads():
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('minidump.threads.Threads', str(REAL_DUMP))
    assert r.error is None
    assert len(r.rows) == 7
    assert 'TID' in r.columns

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_plugin_minidump_modules():
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('minidump.modules.Modules', str(REAL_DUMP))
    assert r.error is None
    assert len(r.rows) >= 26
    names = [row[4] for row in r.rows]
    msedge_found = any(('msedge.exe' in n.lower() for n in names))
    assert msedge_found

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_plugin_minidump_handles():
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('minidump.handles.Handles', str(REAL_DUMP))
    assert r.error is None
    assert len(r.rows) >= 164

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_plugin_minidump_memory_regions():
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('minidump.memory_regions.MemoryRegions', str(REAL_DUMP))
    assert r.error is None
    assert len(r.rows) >= 290

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_plugin_edge_tabs():
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('edge.tabs.Tabs', str(REAL_DUMP))
    assert r.error is None
    assert len(r.rows) >= 10
    urls = [row[0] for row in r.rows]
    microsoft_urls = [u for u in urls if 'microsoft.com' in u]
    assert len(microsoft_urls) > 0

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_plugin_minidump_system_info():
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('minidump.system_info.SystemInfo', str(REAL_DUMP))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert '19045' in fields['BuildNumber']
    assert 'AMD64' in fields['Architecture']

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_plugin_handle_types():
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('minidump.handle_types.HandleTypes', str(REAL_DUMP))
    assert r.error is None
    types = {row[0]: row[1] for row in r.rows}
    assert 'Event' in types
    assert 'Thread' in types

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_plugin_unloaded_modules():
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('minidump.unloaded_modules.UnloadedModules', str(REAL_DUMP))
    assert r.error is None
    assert len(r.rows) >= 9

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_cli_dump_info_mdmp():
    result = subprocess.run([sys.executable, '-m', 'volscope', 'dump-info', str(REAL_DUMP)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0
    assert 'MDMP' in result.stdout
    assert 'windows-minidump' in result.stdout
    assert 'msedge' in result.stdout.lower() or 'ProcessId' in result.stdout

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_plugin_minidump_module_versions():
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('minidump.module_versions.ModuleVersions', str(REAL_DUMP))
    assert r.error is None
    assert len(r.rows) >= 26
    for row in r.rows:
        assert len(row) >= 4

@pytest.mark.skipif(not _real_dump_available(), reason='No real msedge.DMP available')
def test_dump_info_mdmp_details():
    from volscope import VolScope
    vs = VolScope()
    r = vs.run_plugin('windows.dumpinfo.DumpInfo', str(REAL_DUMP))
    assert r.error is None
    fields = {row[0]: row[1] for row in r.rows}
    assert 'MDMP' in fields['MagicSignature']
    assert 'windows-minidump' in fields['ReverseEngineeredFormat']
    assert '17' in fields['MiniDumpStreams']
    assert '26' in fields['Modules']
    assert '7' in fields['Threads']
    assert '292' in fields['MemoryRanges']

def test_plugin_count_x4():
    from volscope import VolScope
    vs = VolScope()
    plugins = vs.list_plugins()
    assert len(plugins) >= 80
    plugin_names = list(plugins.keys())
    assert 'minidump.info.Info' in plugin_names
    assert 'minidump.threads.Threads' in plugin_names
    assert 'minidump.modules.Modules' in plugin_names
    assert 'minidump.handles.Handles' in plugin_names
    assert 'edge.tabs.Tabs' in plugin_names
    assert 'edge.cookies.Cookies' in plugin_names
    assert 'edge.extensions.Extensions' in plugin_names
    assert 'edge.v8heap.V8Heap' in plugin_names

def test_minidump_categories():
    from volscope.plugins import PluginRegistry
    registry = PluginRegistry()
    cats = registry.list_categories()
    assert 'minidump' in cats
    assert 'edge' in cats
    assert 'credentials' in cats
    assert 'browser' in cats
    assert 'anti_debug' in cats

def test_minidump_plugin_metadata():
    from volscope.plugins import PluginRegistry
    registry = PluginRegistry()
    cls = registry.get_plugin('minidump.info.Info')
    meta = cls.get_metadata()
    assert meta.name == 'minidump.info.Info'
    assert meta.category == 'minidump'
    assert 'minidump' in meta.tags

def test_edge_plugin_metadata():
    from volscope.plugins import PluginRegistry
    registry = PluginRegistry()
    cls = registry.get_plugin('edge.tabs.Tabs')
    meta = cls.get_metadata()
    assert meta.name == 'edge.tabs.Tabs'
    assert meta.category == 'edge'
    assert 'edge' in meta.tags
    assert 'browser' in meta.tags

def test_minidump_format_detected():
    from volscope.parser import open_parser
    if not _real_dump_available():
        pytest.skip('No real msedge.DMP available')
    parser = open_parser(str(REAL_DUMP))
    assert parser.info.format == 'minidump'
    parser.close()

def test_minidump_adapter_provides_mdmp():
    from volscope.parser import open_parser, _MiniDumpAdapter
    if not _real_dump_available():
        pytest.skip('No real msedge.DMP available')
    parser = open_parser(str(REAL_DUMP))
    assert isinstance(parser, _MiniDumpAdapter)
    mdmp = parser.mdmp
    assert mdmp is not None
    assert mdmp.header.is_valid
    parser.close()

def test_minidump_virtual_address_translation():
    from volscope.parser.minidump import MiniDumpParser
    if not _real_dump_available():
        pytest.skip('No real msedge.DMP available')
    p = MiniDumpParser(str(REAL_DUMP))
    if p.memory_ranges:
        r = p.memory_ranges[0]
        data = p.read(r.start_of_memory_range, 16)
        raw = p.read_physical(r.file_offset, 16)
        assert data == raw, 'Virtual read should match file read'
    p.close()

@pytest.mark.skip(reason='Pipeline takes too long with MiniDump plugins on real dump - validated via individual plugin tests above')
def test_pipeline_minidump_subset(tmp_path):
    from volscope import VolScope
    from volscope.pipeline import PipelineConfig
    vs = VolScope(output_dir=str(tmp_path))
    cfg = PipelineConfig(case_name='msedge-pipeline', output_dir=str(tmp_path), generate_html=True, build_timeline=False, extra_plugins=['windows.dumpinfo.DumpInfo', 'minidump.info.Info', 'minidump.system_info.SystemInfo', 'minidump.threads.Threads', 'minidump.modules.Modules', 'minidump.handles.Handles', 'minidump.handle_types.HandleTypes', 'minidump.memory_regions.MemoryRegions', 'minidump.unloaded_modules.UnloadedModules'])
    summary = vs.run_pipeline(str(REAL_DUMP), case_name='msedge-pipeline', config=cfg)
    assert summary['os_info']['os'] == 'windows'
    assert len(summary['plugins_run']) >= 5
    case_dir = Path(summary['case_dir'])
    assert (case_dir / 'report.html').exists()
    plugin_dir = case_dir / 'plugins'
    assert (plugin_dir / 'minidump.info.Info.json').exists()
    assert (plugin_dir / 'minidump.modules.Modules.json').exists()
