from __future__ import annotations
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from volscope.audit import AuditTrail
logger = __import__('logging').getLogger('volscope.autodfir')
MITRE_MAP = {'dkom_hidden': {'technique': 'T1564.001', 'name': 'Hide Artifacts: Hidden Files and Directories', 'severity': 'critical', 'kill_chain': 'Defense Evasion'}, 'malfind_rwx': {'technique': 'T1055', 'name': 'Process Injection', 'severity': 'critical', 'kill_chain': 'Privilege Escalation'}, 'module_stomping': {'technique': 'T1055.012', 'name': 'Process Injection: Process Hollowing', 'severity': 'critical', 'kill_chain': 'Defense Evasion'}, 'c2_beacon': {'technique': 'T1071.001', 'name': 'Application Layer Protocol: Web Protocols', 'severity': 'critical', 'kill_chain': 'Command and Control'}, 'c2_config': {'technique': 'T1071.001', 'name': 'Application Layer Protocol: Web Protocols', 'severity': 'critical', 'kill_chain': 'Command and Control'}, 'dns_tunnel': {'technique': 'T1071.004', 'name': 'Application Layer Protocol: DNS', 'severity': 'high', 'kill_chain': 'Command and Control'}, 'suspicious_run_key': {'technique': 'T1547.001', 'name': 'Boot or Logon Autostart Execution: Registry Run Keys', 'severity': 'high', 'kill_chain': 'Persistence'}, 'suspicious_service': {'technique': 'T1543.003', 'name': 'Create or Modify System Process: Windows Service', 'severity': 'high', 'kill_chain': 'Persistence'}, 'suspicious_useragent': {'technique': 'T1071.001', 'name': 'Application Layer Protocol: Web Protocols', 'severity': 'medium', 'kill_chain': 'Command and Control'}, 'base64_payload': {'technique': 'T1027', 'name': 'Obfuscated Files or Information', 'severity': 'high', 'kill_chain': 'Defense Evasion'}, 'go_implant': {'technique': 'T1027.009', 'name': 'Obfuscated Files or Information: Embedded Payloads', 'severity': 'high', 'kill_chain': 'Defense Evasion'}, 'new_service_7045': {'technique': 'T1543.003', 'name': 'Create or Modify System Process: Windows Service', 'severity': 'high', 'kill_chain': 'Persistence'}}

@dataclass
class Finding:
    category: str
    severity: str
    mitre: str
    mitre_name: str
    kill_chain: str
    detail: dict
    artifact_path: str = ''

    def to_dict(self) -> dict:
        return {'category': self.category, 'severity': self.severity, 'mitre': self.mitre, 'mitre_name': self.mitre_name, 'kill_chain': self.kill_chain, 'detail': self.detail, 'artifact': self.artifact_path}

class AutoDfirEngine:

    def __init__(self, output_dir: str | Path, case_name: str='case'):
        self.output_dir = Path(output_dir)
        self.quarantine = self.output_dir / 'quarantine_artifacts'
        self.rules_dir = self.output_dir / 'defense_rules'
        self.quarantine.mkdir(parents=True, exist_ok=True)
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        self.audit = AuditTrail(self.output_dir, case_name=case_name)
        self.findings: list[Finding] = []
        self.risk_score = 0

    def _mitre(self, category: str) -> dict:
        return MITRE_MAP.get(category, {'technique': 'T0000', 'name': 'Uncategorized', 'severity': 'info', 'kill_chain': 'Unknown'})

    def ingest_psxview(self, report: dict) -> None:
        for h in report.get('hidden_dkom', []) or []:
            m = self._mitre('dkom_hidden')
            self.findings.append(Finding(category='dkom_hidden', severity=m['severity'], mitre=m['technique'], mitre_name=m['name'], kill_chain=m['kill_chain'], detail=h))
        for r in report.get('removed_pool', []) or []:
            m = self._mitre('dkom_hidden')
            self.findings.append(Finding(category='dkom_hidden', severity='medium', mitre=m['technique'], mitre_name=m['name'], kill_chain=m['kill_chain'], detail=r))

    def ingest_malfind(self, report: dict, dump_parser=None, auto_dump: bool=True) -> None:
        for f in report.get('findings', []) or []:
            m = self._mitre('malfind_rwx')
            finding = Finding(category='malfind_rwx', severity=m['severity'], mitre=m['technique'], mitre_name=m['name'], kill_chain=m['kill_chain'], detail=f)
            if auto_dump and dump_parser is not None:
                off = f.get('physical_offset') or f.get('vad_start')
                if off:
                    self._dump_artifact(dump_parser, f, finding)
            self.findings.append(finding)

    def _dump_artifact(self, dump_parser, finding_detail: dict, finding: Finding) -> None:
        try:
            pid = finding_detail.get('pid', 0)
            if 'physical_offset' in finding_detail:
                off = int(finding_detail['physical_offset'], 0)
                data = dump_parser.read(off, min(64 * 1024, 1 << 20))
            else:
                va = int(finding_detail.get('vad_start', '0x0'), 0)
                from volscope.windows.kdbg import KdbgEngine
                from volscope.windows.paging86 import X86Translator, detect_pae_mode
                eng = KdbgEngine(dump_parser)
                lay = eng.derive_layout_x86()
                if lay is None:
                    return
                proc = next((p for p in eng.walk_processes(lay) if p.pid == pid), None)
                if proc is None or not proc.directory_table_base:
                    return
                tr = X86Translator(dump_parser, proc.directory_table_base, detect_pae_mode(dump_parser, proc.directory_table_base))
                data = tr.read_virt(va, min(256 * 1024, 1 << 22))
            name = f"injected_pid{pid}_{int(finding_detail.get('vad_start', finding_detail.get('physical_offset', '0x0')), 0):x}.bin"
            path = self.quarantine / name
            path.write_bytes(data)
            sha, b3, size = self.audit.hash_file(path)
            finding.artifact_path = str(path)
            finding.detail['artifact_sha256'] = sha
            finding.detail['artifact_blake3'] = b3
            self.audit.record_action('quarantine_artifact', str(path), extout={'pid': pid, 'size': size}, hash_target=False)
        except Exception as e:
            logger.warning(f'Failed to dump artifact: {e}')

    def ingest_network(self, net_report: dict) -> None:
        for b in net_report.get('beacons', []) or []:
            m = self._mitre('c2_beacon')
            self.findings.append(Finding(category='c2_beacon', severity=m['severity'], mitre=m['technique'], mitre_name=m['name'], kill_chain=m['kill_chain'], detail=b))
        for d in net_report.get('dns_anomalies', []) or []:
            m = self._mitre('dns_tunnel')
            self.findings.append(Finding(category='dns_tunnel', severity=m['severity'], mitre=m['technique'], mitre_name=m['name'], kill_chain=m['kill_chain'], detail=d))
        for a in net_report.get('alerts', []) or []:
            cat = 'suspicious_useragent' if a.get('type') == 'suspicious_user_agent' else 'base64_payload' if a.get('type') == 'base64_payload' else None
            if cat:
                m = self._mitre(cat)
                self.findings.append(Finding(category=cat, severity=m['severity'], mitre=m['technique'], mitre_name=m['name'], kill_chain=m['kill_chain'], detail=a))

    def ingest_c2(self, c2_findings: list) -> None:
        for c in c2_findings or []:
            m = self._mitre('c2_config')
            self.findings.append(Finding(category='c2_config', severity=m['severity'], mitre=m['technique'], mitre_name=m['name'], kill_chain=m['kill_chain'], detail=c))

    def ingest_registry(self, run_key_values: list) -> None:
        for v in run_key_values or []:
            m = self._mitre('suspicious_run_key')
            self.findings.append(Finding(category='suspicious_run_key', severity=m['severity'], mitre=m['technique'], mitre_name=m['name'], kill_chain=m['kill_chain'], detail=v))

    def score(self) -> dict:
        weight = {'critical': 30, 'high': 15, 'medium': 6, 'info': 0}
        total = sum((weight.get(f.severity, 0) for f in self.findings))
        self.risk_score = min(100, total)
        level = 'CRITICAL' if self.risk_score >= 80 else 'HIGH' if self.risk_score >= 50 else 'MEDIUM' if self.risk_score >= 20 else 'LOW' if self.risk_score > 0 else 'CLEAN'
        techniques = sorted({f.mitre for f in self.findings})
        chains = {}
        for f in self.findings:
            chains.setdefault(f.kill_chain, 0)
            chains[f.kill_chain] += 1
        return {'risk_score': self.risk_score, 'level': level, 'techniques': techniques, 'kill_chain_counts': chains, 'finding_count': len(self.findings)}

    def generate_yara(self) -> str:
        strings_decl = []
        seen = set()
        idx = 1
        for f in self.findings:
            detail = f.detail
            sig = detail.get('signature') or ''
            if sig and sig != 'none' and (sig not in seen):
                seen.add(sig)
                strings_decl.append(f'  $sig{idx} = {{ {sig} }}')
                idx += 1
            for key in ('c2_urls', 'user_agent', 'domain', 'remote'):
                val = str(detail.get(key, '')).strip()
                if val and len(val) >= 6 and ('"' not in val) and (val not in seen):
                    seen.add(val)
                    strings_decl.append(f'  $ioc{idx} = "{val[:100]}"')
                    idx += 1
        if not strings_decl:
            strings_decl = ['  $placeholder = "VolScope auto rule (no unique IOC)"']
        body = '\n'.join(strings_decl[:12])
        return f'$rule auto_volscope_findings\n  meta:\n    author = "VolScope Auto-DFIR"\n    description = "Auto-generated from IOC hits in RAM/PCAP"\n    severity = "critical"\n  strings:\n{body}\n  condition:\n    any of them\n'

    def generate_sigma(self) -> str:
        lines = ['title: VolScope Auto-DFIR IOCs', 'status: experimental', 'author: VolScope Auto-DFIR', 'logsource:', '  product: windows', 'detection:', '  selection_ioc:']
        ioc_added = False
        for f in self.findings:
            detail = f.detail
            domain = detail.get('domain') or ''
            remote = detail.get('remote') or ''
            if domain:
                lines.append(f'    - "{domain[:80]}"')
                ioc_added = True
            if remote and ':' in remote:
                ip = remote.split(':')[0]
                lines.append(f'    - "{ip}"')
                ioc_added = True
        if not ioc_added:
            lines.append('    - "volscope-no-ioc"')
        lines.append('  condition: selection_ioc')
        lines.append('  fields:')
        lines.append('    - CommandLine')
        lines.append('    - DestinationIp')
        lines.append('level: critical')
        return '\n'.join(lines) + '\n'

    def generate_suricata(self) -> str:
        rules = []
        ips = set()
        domains = set()
        for f in self.findings:
            detail = f.detail
            remote = str(detail.get('remote', ''))
            if ':' in remote:
                ips.add(remote.split(':')[0])
            if detail.get('domain'):
                domains.add(str(detail['domain'])[:60])
            dst = str(detail.get('dst', ''))
            if ':' in dst:
                ips.add(dst.split(':')[0])
        rules.append('# Suricata rules generated by VolScope Auto-DFIR')
        for ip in sorted(ips)[:10]:
            rules.append(f'alert tcp $HOME_NET any -> [{ip}] any (msg:"VOLSCOPE C2 endpoint {ip}"; flow:to_server; sid:{9000000 + len(rules)}; rev:1;)')
        for dom in sorted(domains)[:10]:
            safe = dom.replace('"', '')
            rules.append(f'alert dns any any -> any any (msg:"VOLSCOPE DGA/C2 domain {safe}"; dns.query; content:"{safe}"; nocase; sid:{9000000 + len(rules)}; rev:1;)')
        if len(rules) == 1:
            rules.append('alert tcp any any -> any any (msg:"VOLSCOPE no IOC"; sid:9000000; rev:1;)')
        return '\n'.join(rules) + '\n'

    def save_all(self) -> dict:
        score = self.score()
        (self.rules_dir / 'ioc.yar').write_text(self.generate_yara(), encoding='utf-8')
        (self.rules_dir / 'ioc_sigma.yml').write_text(self.generate_sigma(), encoding='utf-8')
        (self.rules_dir / 'ioc_suricata.rules').write_text(self.generate_suricata(), encoding='utf-8')
        report = {'case': self.audit.case_name, 'score': score, 'findings': [f.to_dict() for f in self.findings], 'remediation': self._remediation(score)}
        out = self.output_dir / 'autodfir_report.json'
        out.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding='utf-8')
        audit_path = self.audit.save()
        self.audit.lock_artifact(out)
        for f in self.findings:
            if f.artifact_path:
                self.audit.lock_artifact(f.artifact_path)
        for p in self.rules_dir.glob('*'):
            self.audit.lock_artifact(p)
        return {'report': str(out), 'audit_trail': audit_path, 'rules_dir': str(self.rules_dir), 'quarantine_dir': str(self.quarantine), 'score': score}

    def _remediation(self, score: dict) -> list[str]:
        steps = []
        if score['level'] in ('CRITICAL', 'HIGH'):
            steps.append('Isolate the infected host (network containment) immediately, keep it connected to the VolScope server.')
            steps.append('Block C2 IPs/domains at the firewall + DNS sinkhole.')
            steps.append('Collect memory dump + $MFT/Prefetch/event logs 4624/4688/7045 before rebooting.')
            steps.append('Remove persistence: check Run/RunOnce, Scheduled Tasks, Services against the extracted registry keys.')
            steps.append('Push artifact hashes (SHA-256 in quarantine_artifacts) to EDR/IOC management in block mode.')
        elif score['level'] == 'MEDIUM':
            steps.append('Heightened monitoring of PIDs/IPs from the report for 72 hours.')
            steps.append('Verify digital signatures and paths of suspicious processes.')
        else:
            steps.append('No clear attack evidence - store the case in the knowledge base.')
        return steps

    def run_full(self, dump_path: str, pcap_path: str | None=None) -> dict:
        t0 = time.time()
        from volscope.parser import open_parser
        parser = open_parser(dump_path)
        try:
            from volscope.windows.psxview import PsXviewEngine
            from volscope.windows.vad import MalfindEngine
            from volscope.windows.langdetect import C2ScanEngine
            try:
                self.ingest_psxview(PsXviewEngine(parser).run())
            except Exception as e:
                logger.warning(f'psxview error: {e}')
            try:
                self.ingest_malfind(MalfindEngine(parser).run(), dump_parser=parser)
            except Exception as e:
                logger.warning(f'malfind error: {e}')
            try:
                self.ingest_c2(C2ScanEngine(parser).hunt())
            except Exception as e:
                logger.warning(f'c2scan error: {e}')
        finally:
            parser.close()
        if pcap_path:
            try:
                from volscope.network.detector import NetworkDetector
                self.ingest_network(NetworkDetector().full_report(pcap_path))
            except Exception as e:
                logger.warning(f'PCAP error: {e}')
        self.audit.record_action('autodfir_run', dump_path, duration=time.time() - t0, extout={'pcap': pcap_path or ''})
        return self.save_all()
__all__ = ['AutoDfirEngine', 'Finding', 'MITRE_MAP']
