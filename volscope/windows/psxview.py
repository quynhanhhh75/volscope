from __future__ import annotations
import logging
from dataclasses import dataclass, field
from volscope.parser import MemoryParser
from volscope.windows.kdbg import KdbgEngine, LayoutProfile
logger = logging.getLogger('volscope.windows.psxview')
SEVERITY_ORDER = {'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}

@dataclass
class ProcessRecord:
    name: str
    pid: int
    ppid: int
    offset: int
    dtb: int
    peb: int
    in_list: bool = False
    in_scan: bool = False
    in_exit: bool = False
    severity: str = 'info'
    verdict: str = ''
    mitre: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {'name': self.name, 'pid': self.pid, 'ppid': self.ppid, 'offset': hex(self.offset), 'dtb': hex(self.dtb), 'in_pslist': self.in_list, 'in_psscan': self.in_scan, 'exit_time_seen': self.in_exit, 'severity': self.severity, 'verdict': self.verdict, 'mitre': self.mitre}

class PsXviewEngine:

    def __init__(self, parser: MemoryParser, engine: KdbgEngine | None=None):
        self.parser = parser
        self.engine = engine or KdbgEngine(parser)
        self._layout: LayoutProfile | None = None

    def run(self) -> dict:
        ctx = self.engine.locate()
        if ctx is None or ctx.arch != 'x86' or (not ctx.ps_active_process_head_va):
            return {'supported': False, 'reason': 'KDBG/KPCR x86 not found - fallback sang EPROCESS scan'}
        layout = self.engine.derive_layout_x86()
        if layout is None:
            return {'supported': False, 'reason': 'Could not auto-derive the _EPROCESS layout'}
        self._layout = layout
        listed = self.engine.walk_processes(layout)
        scanned = self.engine.scan_pool_processes_x86(layout)
        list_pairs = {(p.pid, p.name) for p in listed}
        scan_pairs = {(p.pid, p.name) for p in scanned}
        records: dict[tuple[int, str], ProcessRecord] = {}
        for p in listed:
            rec = records.setdefault((p.pid, p.name), ProcessRecord(name=p.name, pid=p.pid, ppid=p.ppid, offset=p.offset, dtb=p.directory_table_base, peb=p.peb_virtual))
            rec.in_list = True
        for p in scanned:
            rec = records.setdefault((p.pid, p.name), ProcessRecord(name=p.name, pid=p.pid, ppid=p.ppid, offset=p.offset, dtb=p.directory_table_base, peb=p.peb_virtual))
            rec.in_scan = True
            if (p.pid, p.name) in list_pairs:
                rec.in_list = True
        freed_copies = {}
        seen_pairs = set()
        for p in scanned:
            key = (p.pid, p.name)
            if key in seen_pairs:
                freed_copies.setdefault(key, []).append(hex(p.offset))
            seen_pairs.add(key)
        for rec in records.values():
            if rec.in_list and rec.in_scan:
                rec.verdict = 'Ok'
                rec.severity = 'info'
            elif rec.in_scan and (not rec.in_list):
                rec.verdict = 'UNLINKED from ActiveProcessLinks - DKOM indicator'
                rec.severity = 'critical'
                rec.mitre = ['T1564.001']
            elif rec.in_list and (not rec.in_scan):
                if rec.name in ('Idle', 'System', 'Registry'):
                    rec.verdict = 'Ok (special kernel object)'
                    rec.severity = 'info'
                else:
                    rec.verdict = 'In PsList but missing from pool scan'
                    rec.severity = 'medium'
                    rec.mitre = ['T1564.001']
        ordered = sorted(records.values(), key=lambda r: (-SEVERITY_ORDER[r.severity], r.pid))
        hidden = [r for r in ordered if r.severity == 'critical']
        removed = [r for r in ordered if r.severity == 'medium']
        return {'supported': True, 'pslist_count': len(listed), 'psscan_count': len(scanned), 'total_unique': len(records), 'freed_pool_copies': {f'{k[0]}:{k[1]}': v for k, v in freed_copies.items() if k not in ()}, 'hidden_dkom': [r.to_dict() for r in hidden], 'removed_pool': [r.to_dict() for r in removed], 'layout': layout.to_dict(), 'records': [r.to_dict() for r in ordered]}

    def to_rows(self) -> tuple[list[str], list[list]]:
        report = self.run()
        if not report.get('supported'):
            return ([], [])
        columns = ['Name', 'PID', 'PPID', 'Offset', 'InPsList', 'InPsScan', 'Verdict', 'Severity']
        rows = []
        for r in report['records']:
            rows.append([r['name'], r['pid'], r['ppid'], r['offset'], r['in_pslist'], r['in_psscan'], r['verdict'], r['severity']])
        return (columns, rows)
__all__ = ['PsXviewEngine', 'ProcessRecord']
