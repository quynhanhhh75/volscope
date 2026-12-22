from __future__ import annotations
import logging
import re
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
logger = logging.getLogger('volscope.disk.artifacts')

def _filetime_to_iso(ft: int) -> str:
    if not ft or ft < 1:
        return ''
    unix = (ft - 116444736000000000) / 10000000.0
    if unix < 0 or unix > 4000000000:
        return ''
    return time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(unix))

def _dosdate_to_iso(dd: int, dt: int) -> str:
    try:
        year = 1980 + (dd >> 9)
        month = dd >> 5 & 15
        day = dd & 31
        hour = dt >> 11
        minute = dt >> 5 & 63
        return f'{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:00'
    except Exception:
        return ''

def parse_prefetch(data: bytes, name: str='') -> Optional[dict]:
    if len(data) < 84 or data[:4] != b'SCCA':
        return None
    version = struct.unpack_from('<I', data, 4)[0]
    run_count = struct.unpack_from('<I', data, 12)[0] if False else struct.unpack_from('<I', data, 12)[0]
    run_count = struct.unpack_from('<I', data, 12)[0]
    last_run_time = struct.unpack_from('<Q', data, 16)[0]
    result = {'file': name, 'version': hex(version), 'run_count': run_count, 'last_run': _filetime_to_iso(last_run_time), 'volumes': [], 'resources_sample': []}
    vol_section_size = struct.unpack_from('<I', data, 32)[0]
    pos = 84 + vol_section_size
    if version == 17 and pos + 8 <= len(data):
        info_size = struct.unpack_from('<I', data, pos)[0]
        name_len_off = pos + 4
        if name_len_off + 2 <= len(data):
            name_len = struct.unpack_from('<H', data, name_len_off)[0]
            path_raw = data[name_len_off + 2:name_len_off + 2 + name_len * 2]
            try:
                result['exe_path'] = path_raw.decode('utf-16-le', errors='replace')
            except Exception:
                pass
    strings_start = pos + info_size if 'exe_path' in result and version == 17 else pos
    if strings_start and strings_start + 8 <= len(data):
        str_section_size = struct.unpack_from('<I', data, strings_start)[0]
        str_count = struct.unpack_from('<I', data, strings_start + 4)[0]
        cur = strings_start + 8
        for i in range(min(str_count, 400)):
            if cur + 2 > len(data):
                break
            ln = struct.unpack_from('<H', data, cur)[0]
            raw = data[cur + 2:cur + 2 + ln * 2]
            try:
                s = raw.decode('utf-16-le', errors='replace')
            except Exception:
                break
            if i < 30:
                result['resources_sample'].append(s)
            cur += 2 + ln * 2
    return result

def parse_evt(data: bytes, name: str='', interesting_ids: set | None=None) -> Optional[dict]:
    if len(data) < 48 or data[:4] != b'LfLe':
        return None
    events = []
    pos = 48
    interesting_ids = interesting_ids or {4624, 4625, 4688, 4720, 7045, 528, 529, 540, 592, 593, 680}
    while pos + 48 <= len(data):
        size = struct.unpack_from('<I', data, pos)[0]
        if size < 48 or pos + size > len(data):
            break
        if data[pos + 4:pos + 8] == b'LfLe':
            eid = struct.unpack_from('<I', data, pos + 20)[0] & 65535
            et = struct.unpack_from('<Q', data, pos + 16)[0] if False else struct.unpack_from('<I', data, pos + 16)[0]
            et = struct.unpack_from('<I', data, pos + 16)[0]
            source_len = struct.unpack_from('<I', data, pos + 24)[0]
            source = ''
            try:
                source = data[pos + 36:pos + 36 + min(source_len, 64)].decode('utf-16-le', errors='replace').rstrip('\x00')
            except Exception:
                pass
            events.append({'event_id': eid, 'time': time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(et)), 'source': source, 'flagged': eid in interesting_ids})
        pos += size
    return {'file': name, 'total_events': len(events), 'flagged': [e for e in events if e['flagged']][:100], 'sample': events[:50]}

def find_iis_logs(records: dict, paths: dict) -> list[int]:
    out = []
    for num, rec in records.items():
        if rec.is_dir or rec.is_deleted:
            continue
        p = paths.get(num, '')
        if 'logfiles\\w3svc1' in p.lower() or 'logfiles\\w3svc' in p.lower():
            out.append(num)
    return sorted(out)[:100]

class DiskArtifactsTriage:
    HIVE_TARGETS = ('SYSTEM', 'SOFTWARE', 'SAM', 'SECURITY')
    ARTIFACT_DIRS = ('prefetch', 'system32\\config', 'logfiles', 'windows\\tasks', 'temp')

    def __init__(self, image: 'NtfsImage', output_dir: str | Path):
        self.image = image
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.paths = image.build_paths()
        self.hives: dict[str, Path] = {}
        self.prefetch: list[dict] = []
        self.event_logs: list[dict] = []
        self.iis_logs: list[str] = []

    def run(self, max_prefetch: int=60) -> dict:
        from volscope.windows.registry import HiveParser
        hive_records = {}
        for num, rec in self.image.records.items():
            if rec.is_dir:
                continue
            p = self.paths.get(num, '')
            if 'system32\\config\\' in p.lower():
                base = p.split('\\')[-1].lower()
                if base in ('system', 'software', 'sam', 'security'):
                    prev = hive_records.get(base)
                    if prev is None or (prev[1].is_deleted and (not rec.is_deleted)):
                        hive_records[base] = (num, rec)
        for base, (num, rec) in hive_records.items():
            try:
                data = self.image.extract_file(num)
                out = self.output_dir / f'hive_{base}.bin'
                out.write_bytes(data)
                self.hives[base] = out
            except Exception as e:
                logger.warning(f'Failed to extract hive {base}: {e}')
        pf_parsed = 0
        for num, rec in self.image.records.items():
            if pf_parsed >= max_prefetch:
                break
            if rec.is_dir:
                continue
            p = self.paths.get(num, '')
            if not p.lower().endswith('.pf'):
                continue
            try:
                data = self.image.extract_file(num, max_bytes=2 * 1024 * 1024)
                info = parse_prefetch(data, rec.name)
                if info:
                    self.prefetch.append(info)
                    pf_parsed += 1
            except Exception:
                continue
        for base, num in hive_records.items():
            if base != 'system':
                continue
        return {'hives': {k: str(v) for k, v in self.hives.items()}, 'prefetch_count': len(self.prefetch), 'prefetch': self.prefetch[:20]}

    def registry_triage(self) -> dict:
        from volscope.windows.registry import HiveParser
        out: dict = {'run_keys': [], 'services_suspicious': [], 'computer_name': '', 'user_accounts': []}
        if 'system' in self.hives:
            hive = HiveParser(self.hives['system'].read_bytes(), 'SYSTEM')
            if hive.valid:
                try:
                    sel = hive.get_key('Select')
                    if sel:
                        for v in sel['values']:
                            if v.name == 'Current':
                                out['current_control_set'] = f'ControlSet{v.as_str().zfill(3)}'
                except Exception:
                    pass
                ccs = out.get('current_control_set', 'ControlSet001')
                try:
                    cn = hive.get_key(f'{ccs}\\Control\\ComputerName\\ComputerName')
                    if cn:
                        for v in cn['values']:
                            if v.name == 'ComputerName':
                                out['computer_name'] = v.as_str()
                except Exception:
                    pass
                try:
                    svc = hive.list_subkeys(f'{ccs}\\Services')
                    out['services'] = svc[:200]
                    for s in svc:
                        try:
                            v = hive.get_key(f'{ccs}\\Services\\{s}')
                            if v:
                                img = next((x.as_str() for x in v['values'] if x.name.lower() == 'imagepath'), '')
                                if img and ('\\temp\\' in img.lower() or '\\tmp\\' in img.lower() or 'cmd.exe' in img.lower() or ('%temp%' in img.lower()) or (not img.lower().startswith(('c:\\windows', '\\??\\c:\\windows', 'system32')))):
                                    out['services_suspicious'].append({'service': s, 'imagepath': img[:200]})
                        except Exception:
                            continue
                except Exception:
                    pass
        if 'software' in self.hives:
            hive = HiveParser(self.hives['software'].read_bytes(), 'SOFTWARE')
            if hive.valid:
                for ccs in ('ControlSet001', 'ControlSet002'):
                    pass
                try:
                    run = hive.get_key('Microsoft\\Windows\\CurrentVersion\\Run')
                    if run:
                        for v in run['values']:
                            out['run_keys'].append({'hive': 'SOFTWARE', 'key': 'Run', 'name': v.name, 'value': v.as_str()[:300]})
                except Exception:
                    pass
        if 'sam' in self.hives:
            hive = HiveParser(self.hives['sam'].read_bytes(), 'SAM')
            if hive.valid:
                try:
                    names = hive.list_subkeys('SAM\\Domains\\Account\\Users\\Names')
                    out['user_accounts'] = names[:50]
                except Exception:
                    pass
        return out
__all__ = ['DiskArtifactsTriage', 'parse_prefetch', 'parse_evt', 'find_partitions']
