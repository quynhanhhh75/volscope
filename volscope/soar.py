from __future__ import annotations
import fnmatch
import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
import yaml
logger = logging.getLogger('volscope.soar')

@dataclass
class PlaybookAction:
    kind: str
    params: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {'kind': self.kind, 'params': self.params}

ACTION_KINDS = ('log', 'contain_host', 'release_host', 'push_iocs', 'quarantine_artifact', 'trigger_ram_dump', 'webhook', 'siem_export', 'block_ip')

@dataclass
class PlaybookRule:
    rule_id: str
    description: str = ''
    conditions: dict[str, Any] = field(default_factory=dict)
    actions: list[PlaybookAction] = field(default_factory=list)
    severity: str = 'high'
    enabled: bool = True
    max_runs: int = 1

    def to_dict(self) -> dict:
        return {'rule_id': self.rule_id, 'description': self.description, 'conditions': self.conditions, 'severity': self.severity, 'enabled': self.enabled, 'max_runs': self.max_runs, 'actions': [a.to_dict() for a in self.actions]}

@dataclass
class RuleMatch:
    rule: PlaybookRule
    finding: dict[str, Any]
    action_results: list[dict[str, Any]] = field(default_factory=list)
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {'rule_id': self.rule.rule_id, 'description': self.rule.description, 'severity': self.rule.severity, 'finding': self._safe_finding(), 'action_results': self.action_results, 'ts': self.ts}

    def _safe_finding(self) -> dict:
        out = {}
        for k, v in self.finding.items():
            if isinstance(v, (bytes, bytearray)):
                out[k] = v.hex()
            else:
                out[k] = v
        return out

def _wildcard_match(pattern: str, value: Any) -> bool:
    if pattern == '*':
        return True
    s = str(value)
    if '*' in pattern or '?' in pattern or '[' in pattern:
        return fnmatch.fnmatchcase(s.lower(), pattern.lower())
    return s.lower() == pattern.lower()

def _numeric_match(pattern: str, value: Any) -> bool:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return False
    pattern = str(pattern).strip()
    if pattern.startswith('>='):
        return v >= float(pattern[2:])
    if pattern.startswith('<='):
        return v <= float(pattern[2:])
    if pattern.startswith('>'):
        return v > float(pattern[1:])
    if pattern.startswith('<'):
        return v < float(pattern[1:])
    return v == float(pattern)

def _version_match(pattern: str, value: Any) -> bool:
    try:
        p = tuple(int(x) for x in str(pattern).split('.'))
        v = tuple(int(x) for x in str(value).split('.')[:len(p)])
        return v == p
    except (ValueError, TypeError):
        return False

def match_condition(key: str, pattern: Any, finding: dict[str, Any]) -> bool:
    """Match one condition (key, pattern) against a flat finding dict.

    Nested keys use dotted paths. Patterns support wildcards for strings,
    comparison operators for numbers, and negation via leading '!'.
    """
    if key.startswith('!'):
        return not match_condition(key[1:], pattern, finding)
    value: Any = finding
    for part in key.split('.'):
        if not isinstance(value, dict) or part not in value:
            return False
        value = value[part]
    if value is None:
        return False
    if isinstance(pattern, (list, tuple)):
        return any((match_condition(key, p, finding) for p in pattern))
    if isinstance(pattern, bool) or isinstance(value, bool):
        return bool(value) == bool(pattern)
    if isinstance(pattern, (int, float)) and not isinstance(pattern, bool):
        return _numeric_match(str(pattern), value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _numeric_match(str(pattern), value)
    if str(pattern).lstrip('><=!).').replace('.', '').replace('*', '').isdigit():
        return _numeric_match(str(pattern), value)
    if isinstance(value, str) and value.count('.') <= 3 and all((p.replace('*', '').isdigit() for p in str(pattern).split('.'))):
        return _version_match(str(pattern), value)
    return _wildcard_match(str(pattern), value)

class ConditionMatcher:

    def matches(self, conditions: dict[str, Any], finding: dict[str, Any]) -> bool:
        if not conditions:
            return False
        return all((match_condition(k, p, finding) for k, p in conditions.items()))

class ActionExecutor:
    """Execute SOAR actions. All mutating actions are no-ops in dry_run mode.

    Integrations (CrowdStrike Falcon, webhook, SIEM) are attached by the
    caller; the executor falls back to logging when they are absent.
    """

    def __init__(self, dry_run: bool=True, falcon: Any=None, audit: Any=None, case_dir: Path | None=None):
        self.dry_run = dry_run
        self.falcon = falcon
        self.audit = audit
        self.case_dir = Path(case_dir) if case_dir else None

    def execute(self, action: PlaybookAction, finding: dict[str, Any], rule_id: str) -> dict[str, Any]:
        handler = getattr(self, f'_do_{action.kind}', None)
        if handler is None:
            return {'action': action.kind, 'status': 'unsupported', 'detail': f'unknown action kind: {action.kind}'}
        try:
            detail = handler(action.params, finding, rule_id)
            status = 'dry-run' if self.dry_run else 'executed'
        except Exception as e:
            logger.exception(f'SOAR action {action.kind} failed')
            return {'action': action.kind, 'status': 'error', 'detail': str(e)}
        out = {'action': action.kind, 'status': status, 'detail': detail}
        if self.audit is not None and not self.dry_run:
            try:
                self.audit.record_action(f'soar.{action.kind}', str(detail), extout={'rule_id': rule_id, 'finding': {k: v for k, v in finding.items() if isinstance(v, (str, int, float, bool))}})
            except Exception:
                pass
        return out

    def _do_log(self, params: dict, finding: dict, rule_id: str) -> str:
        msg = params.get('message', 'SOAR rule triggered')
        line = f'[{rule_id}] {msg} | finding={json.dumps(RuleMatch(rule=PlaybookRule(rule_id), finding=finding)._safe_finding(), default=str)}'
        logger.info(line)
        if self.case_dir is not None:
            log_path = self.case_dir / 'soar_actions.log'
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(log_path, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
        return line[:200]

    def _do_contain_host(self, params: dict, finding: dict, rule_id: str) -> str:
        aid = params.get('aid') or finding.get('aid') or finding.get('host_aid', '')
        if self.falcon is None or self.dry_run or not aid:
            return f'would contain host aid={aid} (falcon={"attached" if self.falcon else "absent"})'
        self.falcon.contain_host(aid)
        return f'containment requested for aid={aid}'

    def _do_release_host(self, params: dict, finding: dict, rule_id: str) -> str:
        aid = params.get('aid') or finding.get('aid') or finding.get('host_aid', '')
        if self.falcon is None or self.dry_run or not aid:
            return f'would release host aid={aid}'
        self.falcon.release_host(aid)
        return f'release requested for aid={aid}'

    def _do_push_iocs(self, params: dict, finding: dict, rule_id: str) -> str:
        iocs = params.get('iocs') or finding.get('iocs') or []
        if isinstance(iocs, str):
            iocs = [iocs]
        iocs = [{'type': params.get('ioc_type', 'sha256'), 'value': v} for v in iocs if v]
        if not iocs:
            return 'no IOCs to push'
        if self.falcon is None or self.dry_run:
            return f'would push {len(iocs)} IOCs (action={params.get("action", "prevent")})'
        res = self.falcon.push_iocs_to_falcon(iocs, action=params.get('action', 'prevent'))
        return f'pushed {len(iocs)} IOCs: {res}'

    def _do_quarantine_artifact(self, params: dict, finding: dict, rule_id: str) -> str:
        path = finding.get('artifact_path') or params.get('path', '')
        if not path:
            return 'no artifact path in finding'
        if self.dry_run:
            return f'would quarantine {path}'
        if self.case_dir is None:
            return 'no case dir configured for quarantine'
        import hashlib
        import shutil
        src = Path(path)
        if not src.exists():
            return f'artifact not found: {path}'
        qdir = self.case_dir / 'quarantine_artifacts'
        qdir.mkdir(parents=True, exist_ok=True)
        dst = qdir / f'{src.name}.{hashlib.sha256(src.read_bytes()).hexdigest()[:8]}.quarantined'
        shutil.copy2(src, dst)
        return f'quarantined to {dst}'

    def _do_trigger_ram_dump(self, params: dict, finding: dict, rule_id: str) -> str:
        aid = finding.get('aid') or params.get('aid', '')
        if self.falcon is None or self.dry_run:
            return f'would trigger RAM capture on aid={aid}'
        if not aid:
            return 'no agent id for RAM capture'
        res = self.falcon.pull_memory_via_rtr(aid, command=params.get('command', ''))
        return f'RAM capture requested: {res}'

    def _do_webhook(self, params: dict, finding: dict, rule_id: str) -> str:
        url = params.get('url', '')
        if not url:
            return 'no webhook url'
        if self.dry_run:
            return f'would POST alert to {url}'
        import urllib.request
        payload = json.dumps({'rule_id': rule_id, 'finding': RuleMatch(rule=PlaybookRule(rule_id), finding=finding)._safe_finding(), 'ts': time.time()}).encode('utf-8')
        req = urllib.request.Request(url, data=payload, headers={'Content-Type': 'application/json'}, method='POST')
        with urllib.request.urlopen(req, timeout=10) as resp:
            return f'webhook {resp.status}'

    def _do_siem_export(self, params: dict, finding: dict, rule_id: str) -> str:
        if self.case_dir is None:
            return 'no case dir for SIEM export'
        out = self.case_dir / 'soar_siem_events.jsonl'
        out.parent.mkdir(parents=True, exist_ok=True)
        event = {'rule_id': rule_id, 'finding': RuleMatch(rule=PlaybookRule(rule_id), finding=finding)._safe_finding(), 'ts': time.time(), 'action': 'siem_export'}
        with open(out, 'a', encoding='utf-8') as f:
            f.write(json.dumps(event, default=str) + '\n')
        return f'event appended to {out}'

    def _do_block_ip(self, params: dict, finding: dict, rule_id: str) -> str:
        ip = finding.get('ip') or finding.get('remote_ip') or params.get('ip', '')
        if not ip:
            return 'no IP in finding'
        if self.falcon is None or self.dry_run:
            return f'would block IP {ip}'
        res = self.falcon.push_iocs_to_falcon([{'type': 'ip', 'value': ip}], action='prevent')
        return f'IP {ip} blocked via IOC push: {res}'

class SoarEngine:
    """YAML-driven SOAR playbook automation over VolScope findings.

    A playbook file contains rules with conditions (matched against each
    finding dict, dotted paths + wildcards/comparisons) and actions
    (contain_host, push_iocs, quarantine_artifact, trigger_ram_dump,
    webhook, siem_export, block_ip, log). Actions run through
    ActionExecutor; in dry-run mode everything is logged but nothing
    external is touched.

    Usage:
        engine = SoarEngine.load('playbook.yaml', dry_run=True)
        matches = engine.evaluate(findings)
        report  = engine.run_report()
    """

    def __init__(self, rules: list[PlaybookRule], dry_run: bool=True, falcon: Any=None, audit: Any=None, case_dir: Path | str | None=None):
        self.rules = [r for r in rules if r.enabled]
        self.dry_run = dry_run
        self.matcher = ConditionMatcher()
        self.executor = ActionExecutor(dry_run=dry_run, falcon=falcon, audit=audit, case_dir=Path(case_dir) if case_dir else None)
        self.matches: list[RuleMatch] = []
        self._run_counts: dict[str, int] = {}

    @classmethod
    def load(cls, playbook_path: str | Path, dry_run: bool=True, falcon: Any=None, audit: Any=None, case_dir: Path | str | None=None) -> 'SoarEngine':
        path = Path(playbook_path)
        if not path.exists():
            raise FileNotFoundError(f'playbook not found: {path}')
        with open(path, encoding='utf-8') as f:
            data = yaml.safe_load(f) or {}
        rules = cls.parse_rules(data)
        logger.info(f'Loaded playbook {path.name}: {len(rules)} rules ({len([r for r in rules if not r.enabled])} disabled)')
        return cls(rules, dry_run=dry_run, falcon=falcon, audit=audit, case_dir=case_dir)

    @staticmethod
    def parse_rules(data: dict) -> list[PlaybookRule]:
        rules: list[PlaybookRule] = []
        for entry in data.get('rules', data.get('playbooks', [])):
            if isinstance(entry, str):
                continue
            rule_id = entry.get('rule_id') or entry.get('id', '')
            if not rule_id:
                continue
            actions = []
            for a in entry.get('actions', []):
                if isinstance(a, str):
                    actions.append(PlaybookAction(kind=a))
                elif isinstance(a, dict):
                    kind = a.get('kind') or a.get('type') or a.get('do', '')
                    if kind:
                        params = a.get('params') or a.get('with') or {k: v for k, v in a.items() if k not in ('kind', 'type', 'do', 'params', 'with')}
                        actions.append(PlaybookAction(kind=kind, params=params))
            rules.append(PlaybookRule(rule_id=rule_id, description=entry.get('description', ''), conditions=entry.get('conditions') or entry.get('when') or {}, actions=actions, severity=entry.get('severity', 'high'), enabled=bool(entry.get('enabled', True)), max_runs=int(entry.get('max_runs', 1))))
        return rules

    def evaluate(self, findings: list[dict[str, Any]], execute: bool=True) -> list[RuleMatch]:
        """Match rules against findings; execute actions for new matches."""
        self.matches = []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            for rule in self.rules:
                if self._run_counts.get(rule.rule_id, 0) >= rule.max_runs:
                    continue
                if self.matcher.matches(rule.conditions, finding):
                    match = RuleMatch(rule=rule, finding=finding)
                    if execute:
                        for action in rule.actions:
                            if action.kind not in ACTION_KINDS:
                                match.action_results.append({'action': action.kind, 'status': 'unsupported', 'detail': f'unknown action kind: {action.kind}'})
                                continue
                            match.action_results.append(self.executor.execute(action, finding, rule.rule_id))
                        self._run_counts[rule.rule_id] = self._run_counts.get(rule.rule_id, 0) + 1
                    self.matches.append(match)
                    logger.info(f'SOAR match: {rule.rule_id} <- finding {finding.get("plugin_name", "?")}')
        return self.matches

    def run_report(self) -> dict:
        return {'dry_run': self.dry_run, 'rules_total': len(self.rules), 'matches': [m.to_dict() for m in self.matches], 'match_count': len(self.matches), 'ts': time.time()}

    def save_report(self, path: str | Path) -> str:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.run_report(), indent=2, default=str), encoding='utf-8')
        return str(path)

BUILTIN_PLAYBOOK = {'rules': [{'rule_id': 'hidden-process-dkom', 'description': 'DKOM hidden process detected via psxview diff', 'conditions': {'plugin_name': 'windows.psxview.PsXview', 'hidden_count': '>0'}, 'severity': 'critical', 'actions': [{'kind': 'siem_export'}, {'kind': 'log', 'params': {'message': 'Hidden process (DKOM) - host isolation recommended'}}]}, {'rule_id': 'c2-beacon-detected', 'description': 'Beaconing C2 pattern in PCAP or memory', 'conditions': {'category': 'c2'}, 'severity': 'critical', 'actions': [{'kind': 'block_ip'}, {'kind': 'siem_export'}, {'kind': 'trigger_ram_dump'}]}, {'rule_id': 'malfind-injection', 'description': 'Injected shellcode in a process VAD', 'conditions': {'plugin_name': 'windows.malfind2.MalfindVad'}, 'severity': 'high', 'actions': [{'kind': 'quarantine_artifact'}, {'kind': 'siem_export'}]}, {'rule_id': 'credential-dump-attempt', 'description': 'LSASS access pattern or credential dumping tooling', 'conditions': {'tags': '*credential*'}, 'severity': 'high', 'actions': [{'kind': 'log', 'params': {'message': 'Credential dumping - rotate credentials and contain host'}}, {'kind': 'push_iocs'}]}]}
__all__ = ['SoarEngine', 'PlaybookRule', 'PlaybookAction', 'RuleMatch', 'ConditionMatcher', 'ActionExecutor', 'match_condition', 'BUILTIN_PLAYBOOK']
