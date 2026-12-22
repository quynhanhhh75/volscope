from __future__ import annotations
import csv
import io
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from volscope.plugins import PluginRegistry
logger = logging.getLogger('volscope.timeline')

@dataclass
class TimelineEntry:
    timestamp: str
    plugin: str
    event_type: str
    source: str
    description: str
    raw: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {'timestamp': self.timestamp, 'plugin': self.plugin, 'event_type': self.event_type, 'source': self.source, 'description': self.description}

class TimelineBuilder:

    def __init__(self):
        self.registry = PluginRegistry()

    def build(self, dump_path: str, output_path: str | None=None, extract_plugins: list[str] | None=None) -> dict:
        all_entries: list[TimelineEntry] = []
        errors: list[str] = []
        from volscope.autodetect import OSDetector
        os_info = OSDetector().detect(dump_path)
        os_type = os_info.get('os', 'windows')
        if os_type == 'windows':
            plugins = ['windows.pslist.PsList', 'windows.psscan.PsScan', 'windows.malfind.Malfind', 'windows.netscan.NetScan', 'windows.svcscan.SvcScan', 'windows.cmdscan.CmdScan']
        elif os_type == 'linux':
            plugins = []
        else:
            plugins = ['windows.pslist.PsList']
        if extract_plugins:
            plugins.extend(extract_plugins)
        for plugin_name in plugins:
            try:
                result = self.registry.run_plugin(plugin_name, dump_path)
                if result.error:
                    errors.append(f'{plugin_name}: {result.error}')
                    continue
                entries = self._extract(plugin_name, result)
                all_entries.extend(entries)
            except Exception as e:
                errors.append(f'{plugin_name}: {type(e).__name__}: {e}')

        def _sort_key(e: TimelineEntry):
            if not e.timestamp or e.timestamp == 'N/A':
                return (1, '')
            try:
                dt = datetime.fromisoformat(e.timestamp.replace('Z', '+00:00'))
                return (0, dt)
            except Exception:
                return (1, e.timestamp)
        all_entries.sort(key=_sort_key)
        anomalies = self._detect_anomalies(all_entries)
        csv_text = self._entries_to_csv(all_entries)
        if output_path:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            Path(output_path).write_text(csv_text, encoding='utf-8')
        stats: dict[str, int] = {}
        for e in all_entries:
            stats[e.event_type] = stats.get(e.event_type, 0) + 1
        return {'entries': all_entries, 'csv': csv_text, 'anomalies': anomalies, 'stats': stats, 'errors': errors, 'total_events': len(all_entries), 'os_detected': os_type}

    def _extract(self, plugin_name: str, result) -> list[TimelineEntry]:
        entries: list[TimelineEntry] = []
        col_map = {col: i for i, col in enumerate(result.columns)}
        ts_col = col_map.get('CreateTime') or col_map.get('ExitTime') or col_map.get('LastRun') or col_map.get('Time')
        src_col = col_map.get('Name') or col_map.get('Process') or col_map.get('Source') or col_map.get('ServiceName') or col_map.get('Command') or 0
        if ts_col is None:
            return [TimelineEntry(timestamp='N/A', plugin=plugin_name, event_type=plugin_name.split('.')[-1].lower(), source=plugin_name, description=f'{len(result.rows)} rows')]
        for row in result.rows:
            ts = self._normalize_ts(row[ts_col]) if ts_col < len(row) else 'N/A'
            src = str(row[src_col]) if src_col < len(row) else plugin_name
            desc_parts = []
            for col, idx in col_map.items():
                if col not in ('CreateTime', 'ExitTime', 'Name', 'Process', 'Source', 'Time', 'LastRun'):
                    if idx < len(row):
                        desc_parts.append(f'{col}={row[idx]}')
            entries.append(TimelineEntry(timestamp=ts, plugin=plugin_name, event_type=self._event_type_from_plugin(plugin_name), source=src, description=', '.join(desc_parts[:5])))
        return entries

    def _normalize_ts(self, value: Any) -> str:
        if not value:
            return 'N/A'
        if isinstance(value, datetime):
            return value.isoformat()
        s = str(value).strip()
        if not s:
            return 'N/A'
        try:
            return datetime.fromisoformat(s.replace('Z', '+00:00')).isoformat()
        except Exception:
            pass
        try:
            return datetime.fromisoformat(s).isoformat()
        except Exception:
            pass
        return s

    def _event_type_from_plugin(self, name: str) -> str:
        last = name.split('.')[-1].lower()
        if 'pslist' in last or 'psscan' in last:
            return 'process_listed'
        if 'malfind' in last:
            return 'memory_injection'
        if 'netscan' in last:
            return 'network_connection'
        if 'svcscan' in last:
            return 'service_listed'
        if 'cmdscan' in last:
            return 'cmd_command'
        return last

    def _entries_to_csv(self, entries: list[TimelineEntry]) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(['timestamp', 'plugin', 'event_type', 'source', 'description'])
        for e in entries:
            writer.writerow([e.timestamp, e.plugin, e.event_type, e.source, e.description])
        return buf.getvalue()

    def _detect_anomalies(self, entries: list[TimelineEntry]) -> list[dict]:
        anomalies: list[dict] = []
        for e in entries:
            if e.event_type == 'memory_injection':
                anomalies.append({'type': 'memory_injection', 'severity': 'high', 'source': e.source, 'description': f'Injected code detected: {e.description}'})
        for e in entries:
            if e.event_type == 'network_connection':
                desc = e.description.lower()
                if any((p in desc for p in ['4444', '1337', '9999', '6667'])):
                    anomalies.append({'type': 'suspicious_port', 'severity': 'high', 'source': e.source, 'description': f'Connection to a suspicious port: {e.description}'})
        procs: dict[str, datetime] = {}
        for e in entries:
            if e.event_type == 'process_create' or e.event_type == 'process_listed':
                try:
                    dt = datetime.fromisoformat(e.timestamp.replace('Z', '+00:00'))
                    if e.source not in procs:
                        procs[e.source] = dt
                except Exception:
                    pass
        return anomalies
__all__ = ['TimelineBuilder', 'TimelineEntry']
