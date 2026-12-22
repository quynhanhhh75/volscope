import json
from pathlib import Path
import pytest
from volscope.soar import SoarEngine, PlaybookRule, PlaybookAction, match_condition, BUILTIN_PLAYBOOK

@pytest.fixture
def playbook_file(tmp_path):
    p = tmp_path / 'playbook.yaml'
    p.write_text("""
rules:
  - rule_id: hidden-process
    description: DKOM hidden process
    conditions:
      plugin_name: windows.psxview.PsXview
      hidden_count: '>0'
    severity: critical
    actions:
      - kind: log
        params: {message: 'isolate host'}
      - kind: siem_export
  - rule_id: c2-beacon
    description: C2 beaconing
    conditions:
      category: c2
      severity: '*'
    severity: critical
    actions:
      - kind: block_ip
  - rule_id: disabled-rule
    description: never fires
    enabled: false
    conditions: {category: c2}
    actions:
      - kind: log
""")
    return p

def test_load_and_parse(playbook_file):
    eng = SoarEngine.load(playbook_file, case_dir=None)
    assert len(eng.rules) == 2  # disabled rule filtered out
    assert eng.rules[0].rule_id == 'hidden-process'
    assert eng.rules[0].actions[0].kind == 'log'
    assert eng.rules[0].conditions['hidden_count'] == '>0'

def test_match_condition_operators():
    f = {'plugin_name': 'windows.psxview.PsXview', 'hidden_count': 4, 'severity': 'critical', 'category': 'c2'}
    assert match_condition('hidden_count', '>0', f) is True
    assert match_condition('hidden_count', '>=4', f) is True
    assert match_condition('hidden_count', '<4', f) is False
    assert match_condition('hidden_count', 4, f) is True
    assert match_condition('plugin_name', 'windows.psxview.PsXview', f) is True
    assert match_condition('plugin_name', '*psxview*', f) is True
    assert match_condition('category', 'c2', f) is True
    assert match_condition('category', 'network', f) is False
    assert match_condition('severity', '*', f) is True
    assert match_condition('!category', 'network', f) is True

def test_dotted_path_condition():
    f = {'process': {'pid': 123, 'name': 'lsass.exe'}}
    assert match_condition('process.pid', 123, f) is True
    assert match_condition('process.name', 'lsass*', f) is True
    assert match_condition('process.parent', 5, f) is False

def test_evaluate_dry_run(playbook_file, tmp_path):
    eng = SoarEngine.load(playbook_file, dry_run=True, case_dir=tmp_path)
    findings = [
        {'plugin_name': 'windows.psxview.PsXview', 'hidden_count': 4, 'category': 'process'},
        {'plugin_name': 'windows.pslist.PsList', 'hidden_count': 0, 'category': 'process'},
        {'category': 'c2', 'ip': '203.0.113.9', 'severity': 'high'},
    ]
    matches = eng.evaluate(findings)
    matched_ids = [m.rule.rule_id for m in matches]
    assert 'hidden-process' in matched_ids
    assert 'c2-beacon' in matched_ids
    # disabled rule must not fire
    assert 'disabled-rule' not in matched_ids
    # dry-run: block_ip reports 'would block' but touches nothing
    c2 = [m for m in matches if m.rule.rule_id == 'c2-beacon'][0]
    kinds = [r['action'] for r in c2.action_results]
    assert 'block_ip' in kinds
    assert all(r['status'] == 'dry-run' for r in c2.action_results if r['action'] == 'block_ip')

def test_max_runs_limit(playbook_file, tmp_path):
    eng = SoarEngine.load(playbook_file, dry_run=True, case_dir=tmp_path)
    findings = [{'plugin_name': 'windows.psxview.PsXview', 'hidden_count': 4}, {'plugin_name': 'windows.psxview.PsXview', 'hidden_count': 7}]
    matches = eng.evaluate(findings)
    assert len(matches) == 1  # second finding blocked by max_runs=1

def test_builtin_playbook_shape():
    assert any((r['rule_id'] == 'hidden-process-dkom' for r in BUILTIN_PLAYBOOK['rules']))
    for r in BUILTIN_PLAYBOOK['rules']:
        assert r['conditions']
        assert r['actions']
        for a in r['actions']:
            assert a['kind'] in ('log', 'contain_host', 'release_host', 'push_iocs', 'quarantine_artifact', 'trigger_ram_dump', 'webhook', 'siem_export', 'block_ip')

def test_builtin_playbook_file_loads():
    import volscope
    path = Path(volscope.__file__).parent / 'soar_builtin.yaml'
    eng = SoarEngine.load(path, case_dir=None)
    assert len(eng.rules) >= 4

def test_report_and_save(tmp_path):
    eng = SoarEngine(rules=[PlaybookRule(rule_id='r1', conditions={'category': 'c2'}, actions=[PlaybookAction(kind='siem_export')])], dry_run=True, case_dir=tmp_path)
    eng.evaluate([{'category': 'c2', 'ip': '1.2.3.4'}])
    report = eng.run_report()
    assert report['match_count'] == 1
    assert report['dry_run'] is True
    out = eng.save_report(tmp_path / 'r.json')
    data = json.loads(Path(out).read_text())
    assert data['matches'][0]['rule_id'] == 'r1'

def test_siem_export_action_writes_events(tmp_path):
    eng = SoarEngine.load_playbook_file = None
    eng = SoarEngine(rules=[PlaybookRule(rule_id='c2', conditions={'category': 'c2'}, actions=[PlaybookAction(kind='siem_export')])], dry_run=True, case_dir=tmp_path)
    eng.evaluate([{'category': 'c2', 'ip': '203.0.113.9'}])
    events_file = tmp_path / 'soar_siem_events.jsonl'
    assert events_file.exists()
    lines = [json.loads(l) for l in events_file.read_text().splitlines() if l.strip()]
    assert lines and lines[0]['rule_id'] == 'c2'
    assert lines[0]['finding']['ip'] == '203.0.113.9'

def test_unsupported_action(playbook_file, tmp_path):
    rule = PlaybookRule(rule_id='x', conditions={'category': 'c2'}, actions=[PlaybookAction(kind='nope')])
    eng = SoarEngine(rules=[rule], dry_run=True, case_dir=tmp_path)
    matches = eng.evaluate([{'category': 'c2'}])
    assert matches[0].action_results[0]['status'] == 'unsupported'

def test_builtin_playbook_matches_malfind(tmp_path):
    import volscope
    path = Path(volscope.__file__).parent / 'soar_builtin.yaml'
    eng = SoarEngine.load(path, dry_run=True, case_dir=tmp_path)
    findings = [{'plugin_name': 'windows.malfind2.MalfindVad', 'pid': 484, 'category': 'process', 'severity': 'high', 'tags': []}]
    matches = eng.evaluate(findings)
    ids = [m.rule.rule_id for m in matches]
    assert 'malfind-injection' in ids
