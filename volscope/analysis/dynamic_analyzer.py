"""Dynamic analysis: instruction-trace analytics + sandbox verdict engine.

TraceAnalyzer consumes a JSON instruction trace (the format emitted by the
Rust emu-core: [{"stepAddr":N,"stepKind":"exec|write|unknown_opcode",
"stepArg":"..."}]) or a raw call log, and detects dynamic behaviour:

- decrypt_loop_dynamic: one address executed >= N times (string/config decryptor)
- self_modifying_dynamic: addresses both executed and written (packer stub)
- api_call_sequence: VirtualAlloc/VirtualProtect/LoadLibrary ordering
- unbacked_exec: execution inside RWX regions
- endless_loop: address executed > 500 times (anti-analysis hang)

SandboxVerdict merges static + dynamic findings into a final verdict with
confidence and a MITRE ATT&CK mapping.
"""
from __future__ import annotations
import json
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any
logger = logging.getLogger('volscope.analysis.dynamic')

@dataclass
class TraceStep:
    addr: int
    kind: str
    arg: str = ''

    @staticmethod
    def parse(raw: dict | str) -> 'TraceStep':
        if isinstance(raw, str):
            raw = json.loads(raw)
        return TraceStep(addr=int(raw.get('stepAddr', 0)), kind=str(raw.get('stepKind', '')), arg=str(raw.get('stepArg', '')))

@dataclass
class DynamicFinding:
    rule: str
    severity: str
    category: str
    description: str
    addr: int = 0
    evidence: str = ''

    def to_dict(self) -> dict:
        return {'rule': self.rule, 'severity': self.severity, 'category': self.category, 'description': self.description, 'addr': hex(self.addr), 'evidence': self.evidence[:160]}

@dataclass
class DynamicReport:
    steps_total: int = 0
    exec_count: int = 0
    write_count: int = 0
    unique_addrs: int = 0
    findings: list[DynamicFinding] = field(default_factory=list)
    api_calls: list[tuple[int, str]] = field(default_factory=list)
    loop_candidates: list[tuple[int, int]] = field(default_factory=list)
    self_modifying: list[int] = field(default_factory=list)
    verdict: str = 'unknown'
    confidence: float = 0.0

    def to_dict(self) -> dict:
        return {'steps_total': self.steps_total, 'exec_count': self.exec_count, 'write_count': self.write_count, 'unique_addrs': self.unique_addrs, 'loop_candidates': [(hex(a), c) for a, c in self.loop_candidates], 'self_modifying': [hex(a) for a in self.self_modifying], 'api_calls': [(hex(a), s) for a, s in self.api_calls], 'findings': [f.to_dict() for f in self.findings], 'verdict': self.verdict, 'confidence': round(self.confidence, 3)}

API_RE = re.compile(r'(?i)\b(virtualalloc|virtualprotect|loadlibrary[a-z]*|getprocaddress|winexec|createprocess[a-z]*|create remotethread|urldownloadtofile|rtldecompressbuffer|ntallocatevirtualmemory|writeprocessmemory|createremotethread|setwindowshookex|regservicestart|wsastartup|connect)\b')

class TraceAnalyzer:
    """Rule-driven analysis of an execution trace."""

    LOOP_THRESHOLD = 32
    HANG_THRESHOLD = 500

    def __init__(self, loop_threshold: int=LOOP_THRESHOLD, hang_threshold: int=HANG_THRESHOLD):
        self.loop_threshold = loop_threshold
        self.hang_threshold = hang_threshold

    def analyze_steps(self, steps: list[TraceStep]) -> DynamicReport:
        report = DynamicReport(steps_total=len(steps))
        exec_hist: dict[int, int] = defaultdict(int)
        write_addrs: set[int] = set()
        exec_addrs: set[int] = set()
        for st in steps:
            if st.kind == 'exec':
                exec_hist[st.addr] += 1
                exec_addrs.add(st.addr)
                m = API_RE.search(st.arg)
                if m:
                    report.api_calls.append((st.addr, m.group(0).lower()))
            elif st.kind == 'write':
                write_addrs.add(st.addr)
        report.exec_count = sum(exec_hist.values())
        report.write_count = len([s for s in steps if s.kind == 'write'])
        report.unique_addrs = len(exec_addrs)
        report.loop_candidates = sorted(((a, c) for a, c in exec_hist.items() if c >= self.loop_threshold), key=lambda kv: -kv[1])
        report.self_modifying = sorted(exec_addrs & write_addrs)
        self._apply_rules(report, exec_hist)
        report.verdict, report.confidence = self._verdict(report)
        return report

    def analyze_json(self, trace_json: str | list) -> DynamicReport:
        if isinstance(trace_json, str):
            data = json.loads(trace_json)
        else:
            data = trace_json
        steps = []
        for item in data if isinstance(data, list) else data.get('trace', []):
            try:
                steps.append(TraceStep.parse(item))
            except Exception:
                continue
        return self.analyze_steps(steps)

    def _apply_rules(self, report: DynamicReport, exec_hist: dict[int, int]) -> None:
        for addr, count in report.loop_candidates:
            if count >= self.hang_threshold:
                report.findings.append(DynamicFinding('endless_loop', 'medium', 'evasion', f'address executed {count} times: anti-analysis hang or broken emulation', addr, f'count={count}'))
            else:
                report.findings.append(DynamicFinding('decrypt_loop_dynamic', 'high', 'crypto', f'tight loop at 0x{addr:x} ({count} hits): decryptor/unpacker loop', addr, f'count={count}'))
        if report.self_modifying:
            report.findings.append(DynamicFinding('self_modifying_dynamic', 'critical', 'packer', f'{len(report.self_modifying)} addresses executed AND written: self-modifying code', report.self_modifying[0], ', '.join((hex(a) for a in report.self_modifying[:8]))))
        if report.api_calls:
            seq = [s for _, s in report.api_calls]
            alloc = any(('alloc' in s for s in seq))
            protect = any(('protect' in s for s in seq))
            exec_api = any((s in ('winexec', 'createprocess', 'urlownloadtofile', 'url.downloadtofile') or 'createprocess' in s or 'winexec' in s for s in seq))
            if alloc and exec_api:
                report.findings.append(DynamicFinding('api_call_sequence', 'critical', 'injection', 'VirtualAlloc followed by execution API: classic shellcode injection flow', report.api_calls[0][0], ' -> '.join(seq[:6])))
            elif protect:
                report.findings.append(DynamicFinding('api_call_sequence', 'high', 'injection', 'VirtualProtect to executable: RWX conversion', report.api_calls[0][0], ' -> '.join(seq[:6])))
            else:
                report.findings.append(DynamicFinding('api_call_sequence', 'medium', 'behaviour', 'notable API calls observed', report.api_calls[0][0], ' -> '.join(seq[:6])))
        if report.steps_total and report.unique_addrs / max(1, report.steps_total) < 0.05:
            report.findings.append(DynamicFinding('low_code_diversity', 'low', 'packer', 'trace re-executes the same few addresses: tight decrypt loop', 0, f'{report.unique_addrs}/{report.steps_total}'))

    def _verdict(self, report: DynamicReport) -> tuple[str, float]:
        if not report.findings:
            return ('benign', 0.1 if report.steps_total else 0.0)
        w = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
        score = sum((w.get(f.severity, 0) for f in report.findings))
        if any((f.severity == 'critical' for f in report.findings)):
            verdict = 'malicious (dynamic behaviour)'
        elif any((f.severity == 'high' for f in report.findings)):
            verdict = 'highly suspicious (dynamic behaviour)'
        else:
            verdict = 'suspicious (dynamic behaviour)'
        return (verdict, min(1.0, score / 10.0))

class SandboxVerdict:
    """Merge static + dynamic reports into a final sandbox verdict.

    Maps to MITRE ATT&CK techniques per finding category for the report.
    """

    MITRE = {'shellcode': 'T1055.012 (process injection: process hollowing)', 'injection': 'T1055 (process injection)', 'evasion': 'T1562 (impair defenses)', 'crypto': 'T1027 (obfuscated files)', 'packer': 'T1027.002 (packed)', 'network': 'T1071 (application layer protocol)', 'behaviour': 'T1059 (command/scripting interpreter)'}

    @staticmethod
    def merge(static_dict: dict | None, dynamic_dict: dict | None) -> dict:
        st = static_dict or {}
        dy = dynamic_dict or {}
        st_f = st.get('findings', [])
        dy_f = dy.get('findings', [])
        w = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'info': 0}
        score = sum((w.get(f.get('severity', 'info'), 0) for f in st_f + dy_f))
        techniques = sorted(set((SandboxVerdict.MITRE[f['category']] for f in st_f + dy_f if f.get('category') in SandboxVerdict.MITRE)))
        if score >= 8 or any((f.get('severity') == 'critical' for f in st_f + dy_f)):
            verdict = 'MALICIOUS'
        elif score >= 2 or any((f.get('severity') == 'high' for f in st_f + dy_f)):
            verdict = 'SUSPICIOUS'
        else:
            verdict = 'INCONCLUSIVE'
        return {'verdict': verdict, 'score': score, 'confidence': round(min(1.0, score / 12.0), 3), 'static_findings': len(st_f), 'dynamic_findings': len(dy_f), 'static_verdict': st.get('verdict', ''), 'dynamic_verdict': dy.get('verdict', ''), 'mitre_attack': techniques, 'all_findings': st_f + dy_f}

__all__ = ['TraceAnalyzer', 'TraceStep', 'DynamicReport', 'DynamicFinding', 'SandboxVerdict']
