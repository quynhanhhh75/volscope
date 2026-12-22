import sys
import json
import pytest
import subprocess
from pathlib import Path
SAMPLE_DUMP = Path(__file__).parent.parent / 'samples' / 'win10_19041_kernel.dmp'

def _ensure_dump():
    if not SAMPLE_DUMP.exists():
        gen = Path(__file__).parent.parent / 'scripts' / 'generate_kernel_dump.py'
        subprocess.check_call([sys.executable, str(gen), str(SAMPLE_DUMP), str(SAMPLE_DUMP.parent / 'win10_19041_bmp.dmp')])
    return SAMPLE_DUMP

@pytest.fixture(scope='session')
def dump():
    return _ensure_dump()

def test_plugin_count_x2_6():
    from volscope import VolScope
    vs = VolScope()
    plugins = vs.list_plugins()
    assert len(plugins) >= 40, f'Should have 40+ plugins, got {len(plugins)}'
    assert len(plugins) >= 49

def test_plugin_categories():
    from volscope.plugins import PluginRegistry
    registry = PluginRegistry()
    cats = registry.list_categories()
    assert len(cats) >= 10, f'Expected 10+ categories, got {len(cats)}: {list(cats.keys())}'
    assert 'registry' in cats
    assert 'malware' in cats
    assert 'credentials' in cats
    assert 'browser' in cats
    assert 'threat_intel' in cats
    assert 'defense_evasion' in cats

def test_specific_new_plugins_exist():
    from volscope import VolScope
    vs = VolScope()
    plugins = vs.list_plugins()
    new_plugins = ['windows.yarascan.YaraScan', 'windows.malware_family.MalwareFamily', 'windows.iocscan.IocScan', 'windows.bitlocker_keys.BitlockerKeys', 'windows.lsa_secrets.LsaSecrets', 'windows.credentials.Credentials', 'windows.browser.history.BrowserHistory', 'windows.browser.cookies.BrowserCookies', 'windows.clipboard.Clipboard', 'windows.tokens.Tokens', 'windows.envars.Envars', 'windows.privileges.Privileges', 'windows.arp_cache.ArpCache', 'windows.route_table.RouteTable', 'windows.dns_cache.DnsCache', 'windows.vadtree.VadTree', 'windows.handles.Handles', 'windows.poolscan.PoolScan', 'windows.threat_intel.ThreatIntel', 'windows.sigma_rules.SigmaRules', 'windows.hidden_processes.HiddenProcesses', 'windows.antiforensics.AntiForensics', 'windows.system_info.SystemInfo', 'windows.sessions.Sessions', 'windows.network_shares.NetworkShares', 'windows.wmi.Wmi', 'windows.callbacks.Callbacks', 'windows.printer.Printer', 'windows.registry.hivelist.HiveList', 'windows.registry.userassist.UserAssist', 'windows.registry.amcache.AmCache', 'windows.scheduled_tasks.ScheduledTasks']
    for p in new_plugins:
        assert p in plugins, f'Missing new plugin: {p}'

def test_plugin_metadata():
    from volscope.plugins import PluginRegistry
    registry = PluginRegistry()
    cls = registry.get_plugin('windows.malfind.Malfind')
    meta = cls.get_metadata()
    assert meta.name == 'windows.malfind.Malfind'
    assert meta.category == 'malware'
    assert meta.severity == 'high'
    assert 'malware' in meta.tags

def test_plugin_timeout():
    from volscope.plugins import PluginRegistry
    registry = PluginRegistry()
    cls = registry.get_plugin('windows.yarascan.YaraScan')
    assert cls.metadata.timeout_sec == 120.0

def test_parallel_execution(dump):
    import time
    from volscope.plugins import PluginRegistry
    registry = PluginRegistry(max_workers=4, use_cache=True)
    plugins = ['windows.info.Info', 'windows.bugcheck.BugCheck', 'windows.context.Context']
    start = time.time()
    results = registry.run_parallel(plugins, str(dump), max_workers=4)
    duration = time.time() - start
    assert len(results) == 3
    assert duration < 5.0
    for r in results.values():
        assert r.error is None

def test_run_with_dependencies():
    from volscope.plugins import PluginRegistry
    registry = PluginRegistry()
    levels = registry._compute_levels(['windows.info.Info', 'windows.pslist.PsList'])
    assert isinstance(levels, list)
    assert all((isinstance(l, list) for l in levels))

def test_sarif_formatter(dump):
    from volscope import VolScope
    from volscope.formatters import SarifFormatter
    vs = VolScope()
    result = vs.run_plugin('windows.pslist.PsList', str(dump))
    sarif = SarifFormatter()
    sarif.add_plugin_result(result)
    data = sarif.to_dict()
    assert data['version'] == '2.1.0'
    assert '$schema' in data
    assert len(data['runs']) == 1
    assert data['runs'][0]['tool']['driver']['name'] == 'VolScope'
    assert len(data['runs'][0]['results']) == len(result.rows)

def test_stix_formatter(dump):
    from volscope import VolScope
    from volscope.formatters import StixFormatter
    vs = VolScope()
    result = vs.run_plugin('windows.netscan.NetScan', str(dump))
    stix = StixFormatter(case_name='test-case')
    stix.add_plugin_result(result)
    data = stix.to_dict()
    assert data['type'] == 'bundle'
    assert len(data['objects']) > 0
    obs_count = sum((1 for o in data['objects'] if o.get('type') == 'observed-data'))
    assert obs_count > 0

def test_misp_formatter(dump):
    from volscope import VolScope
    from volscope.formatters import MispFormatter
    vs = VolScope()
    result = vs.run_plugin('windows.netscan.NetScan', str(dump))
    misp = MispFormatter(case_name='test-case')
    misp.add_plugin_result(result)
    data = misp.to_dict()
    assert 'Event' in data
    assert data['Event']['info'].startswith('VolScope analysis')
    assert len(data['Event']['Attribute']) > 0

def test_pipeline_generates_all_formats(dump, tmp_path):
    from volscope import VolScope
    from volscope.pipeline import PipelineConfig
    vs = VolScope(output_dir=str(tmp_path))
    summary = vs.run_pipeline(str(dump), case_name='multi-format-test', config=PipelineConfig(case_name='multi-format-test', output_dir=str(tmp_path), generate_html=True, build_timeline=False))
    case_dir = Path(summary['case_dir'])
    assert (case_dir / 'results.sarif').exists()
    assert (case_dir / 'results.stix.json').exists()
    assert (case_dir / 'results.misp.json').exists()
    sarif = json.loads((case_dir / 'results.sarif').read_text())
    assert sarif['version'] == '2.1.0'
    stix = json.loads((case_dir / 'results.stix.json').read_text())
    assert stix['type'] == 'bundle'
    misp = json.loads((case_dir / 'results.misp.json').read_text())
    assert 'Event' in misp

def test_web_ui_health():
    from volscope.web_v2 import app
    from fastapi.testclient import TestClient
    client = TestClient(app)
    r = client.get('/health')
    assert r.status_code == 200
    data = r.json()
    assert data['status'] == 'ok'
    assert data['version'] == '1.0.0'
    assert data['plugins_total'] > 40

def test_web_ui_list_plugins():
    from volscope.web_v2 import app
    from fastapi.testclient import TestClient
    client = TestClient(app)
    r = client.get('/api/v1/plugins')
    assert r.status_code == 200
    plugins = r.json()
    assert len(plugins) > 40

def test_web_ui_categories():
    from volscope.web_v2 import app
    from fastapi.testclient import TestClient
    client = TestClient(app)
    r = client.get('/api/v1/categories')
    assert r.status_code == 200
    cats = r.json()
    assert len(cats) >= 10
    assert 'malware' in cats
    assert 'credentials' in cats

def test_web_ui_dashboard():
    from volscope.web_v2 import app
    from fastapi.testclient import TestClient
    client = TestClient(app)
    r = client.get('/')
    assert r.status_code == 200
    assert 'VolScope' in r.text
    assert 'Dashboard' in r.text

def test_web_ui_status():
    from volscope.web_v2 import app
    from fastapi.testclient import TestClient
    client = TestClient(app)
    r = client.get('/api/v1/status')
    assert r.status_code == 200
    assert 'status' in r.json()

def test_web_ui_scan_page():
    from volscope.web_v2 import app
    from fastapi.testclient import TestClient
    client = TestClient(app)
    r = client.get('/scan')
    assert r.status_code == 200
    assert 'Start Scan' in r.text

def test_web_ui_results_page():
    from volscope.web_v2 import app
    from fastapi.testclient import TestClient
    client = TestClient(app)
    r = client.get('/results')
    assert r.status_code == 200
    assert 'Scan Results' in r.text

def test_docker_file_exists():
    dockerfile = Path(__file__).parent.parent / 'docker' / 'Dockerfile.v2'
    assert dockerfile.exists()
    content = dockerfile.read_text()
    assert 'python:3.12-slim' in content
    assert 'volscope' in content
    assert 'EXPOSE 8000' in content

def test_docker_compose_exists():
    compose = Path(__file__).parent.parent / 'docker' / 'docker-compose.v2.yml'
    assert compose.exists()
    content = compose.read_text()
    assert 'volscope' in content
    assert '8000:8000' in content
    assert 'healthcheck' in content.lower()

def test_pipeline_50_plugins(dump, tmp_path):
    from volscope import VolScope
    from volscope.pipeline import PipelineConfig
    vs = VolScope(output_dir=str(tmp_path))
    summary = vs.run_pipeline(str(dump), case_name='parallel-test', config=PipelineConfig(case_name='parallel-test', output_dir=str(tmp_path), generate_html=True, build_timeline=False))
    assert len(summary['plugins_run']) >= 40, f"Expected 40+ plugins, got {len(summary['plugins_run'])}"
    outputs = summary.get('outputs', {})
    assert 'sarif' in outputs
    assert 'stix' in outputs
    assert 'misp' in outputs

def test_cli_plugins_count(dump):
    result = subprocess.run([sys.executable, '-m', 'volscope', 'plugins'], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0
    assert 'Total 111' in result.stdout  # 105 + 3 cloud + 1 vmdetect + 2 analysis
    assert 'windows.psxview.PsXview' in result.stdout
    assert 'windows.yarascan.YaraScan' in result.stdout
    assert 'windows.credentials.Credentials' in result.stdout

def test_cli_scan_x1000(dump, tmp_path):
    result = subprocess.run([sys.executable, '-m', 'volscope', 'scan', str(dump), '--case-name', 'cli-parallel', '--output-dir', str(tmp_path)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0
    assert 'Plugins run: 4' in result.stdout or 'Plugins run: 5' in result.stdout
    assert 'parallel' in result.stdout.lower()
