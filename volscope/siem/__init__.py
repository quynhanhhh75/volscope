from __future__ import annotations
import json
import logging
import socket
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
logger = logging.getLogger('volscope.siem')
EVENT_SEVERITY: dict[str, str] = {'process_create': 'info', 'process_exit': 'info', 'memory_injection': 'high', 'network_connection': 'medium', 'suspicious_port': 'high', 'cmd_command': 'low', 'console_command': 'low', 'service_listed': 'info', 'short_lived_process': 'medium'}

@dataclass
class SIEMConfig:
    mode: str = 'file'
    output_path: str = 'volscope_events.jsonl'
    http_url: str = ''
    http_method: str = 'POST'
    http_headers: dict[str, str] | None = None
    http_token: str = ''
    http_timeout: float = 10.0
    syslog_host: str = '127.0.0.1'
    syslog_port: int = 514
    syslog_proto: str = 'udp'
    case_name: str = 'volscope'
    host_name: str = ''

    def to_dict(self) -> dict:
        return {'mode': self.mode, 'output_path': self.output_path, 'http_url': self.http_url, 'syslog_host': self.syslog_host, 'syslog_port': self.syslog_port, 'case_name': self.case_name, 'host_name': self.host_name}

class SIEMExporter:

    def __init__(self, config: SIEMConfig | None=None):
        self.config = config or SIEMConfig()

    def export_events(self, events: list[dict], config: SIEMConfig | None=None) -> dict:
        cfg = config or self.config
        normalized = [self._normalize(e, cfg) for e in events]
        return self._dispatch(normalized, cfg)

    def export_anomalies(self, anomalies: list[dict], config: SIEMConfig | None=None) -> dict:
        events = []
        for a in anomalies:
            events.append({'event_type': a.get('type', 'anomaly'), 'timestamp': datetime.now(timezone.utc).isoformat(), 'source': a.get('source', ''), 'description': a.get('description', ''), 'severity': a.get('severity', 'high'), 'raw': a})
        return self.export_events(events, config)

    def export_timeline(self, timeline: dict, config: SIEMConfig | None=None) -> dict:
        entries = timeline.get('entries', [])
        events = []
        for e in entries:
            if hasattr(e, 'to_dict'):
                events.append(e.to_dict())
            elif isinstance(e, dict):
                events.append(e)
        return self.export_events(events, config)

    def _normalize(self, e: dict, cfg: SIEMConfig) -> dict:
        event_type = e.get('event_type', e.get('type', 'unknown'))
        severity = e.get('severity') or EVENT_SEVERITY.get(event_type, 'info')
        return {'@timestamp': e.get('timestamp', e.get('@timestamp', datetime.now(timezone.utc).isoformat())), 'event_type': event_type, 'source': e.get('source', ''), 'severity': severity, 'plugin': e.get('plugin', ''), 'description': e.get('description', ''), 'host': cfg.host_name, 'case': cfg.case_name, 'tool': 'volscope', 'raw': e.get('raw', {})}

    def _dispatch(self, events: list[dict], cfg: SIEMConfig) -> dict:
        if cfg.mode == 'file':
            return self._export_file(events, cfg)
        if cfg.mode == 'http':
            return self._export_http(events, cfg)
        if cfg.mode == 'syslog':
            return self._export_syslog(events, cfg)
        if cfg.mode == 'cef':
            return self._export_cef(events, cfg)
        raise ValueError(f'Mode not supported: {cfg.mode}')

    def _export_file(self, events: list[dict], cfg: SIEMConfig) -> dict:
        path = Path(cfg.output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, 'a', encoding='utf-8') as f:
            for e in events:
                f.write(json.dumps(e, ensure_ascii=False, default=str) + '\n')
        return {'exported': len(events), 'failed': 0, 'errors': [], 'destination': f'file://{path}'}

    def _export_http(self, events: list[dict], cfg: SIEMConfig) -> dict:
        if not cfg.http_url:
            return {'exported': 0, 'failed': len(events), 'errors': ['http_url empty']}
        headers = {'Content-Type': 'application/json'}
        if cfg.http_headers:
            headers.update(cfg.http_headers)
        if cfg.http_token:
            headers['Authorization'] = f'Bearer {cfg.http_token}'
        exported = 0
        failed = 0
        errors = []
        batch_size = 50
        for i in range(0, len(events), batch_size):
            batch = events[i:i + batch_size]
            try:
                req = urllib.request.Request(cfg.http_url, data=json.dumps({'events': batch}).encode('utf-8'), headers=headers, method=cfg.http_method)
                with urllib.request.urlopen(req, timeout=cfg.http_timeout) as resp:
                    if 200 <= resp.status < 300:
                        exported += len(batch)
                    else:
                        failed += len(batch)
                        errors.append(f'HTTP {resp.status}')
            except Exception as e:
                failed += len(batch)
                errors.append(f'{type(e).__name__}: {e}')
        return {'exported': exported, 'failed': failed, 'errors': errors, 'destination': cfg.http_url}

    def _export_syslog(self, events: list[dict], cfg: SIEMConfig) -> dict:
        severity_map = {'info': 6, 'low': 5, 'medium': 4, 'high': 3, 'critical': 2}
        exported = 0
        failed = 0
        errors = []
        sock = None
        try:
            if cfg.syslog_proto == 'tcp':
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5.0)
                sock.connect((cfg.syslog_host, cfg.syslog_port))
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for e in events:
                msg = self._format_syslog(e, cfg)
                try:
                    if cfg.syslog_proto == 'tcp':
                        sock.sendall((msg + '\n').encode('utf-8'))
                    else:
                        sock.sendto(msg.encode('utf-8'), (cfg.syslog_host, cfg.syslog_port))
                    exported += 1
                except Exception as ex:
                    failed += 1
                    if len(errors) < 5:
                        errors.append(str(ex))
        finally:
            if sock:
                sock.close()
        return {'exported': exported, 'failed': failed, 'errors': errors, 'destination': f'syslog://{cfg.syslog_host}:{cfg.syslog_port}'}

    def _export_cef(self, events: list[dict], cfg: SIEMConfig) -> dict:
        path = Path(cfg.output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, 'a', encoding='utf-8') as f:
            for e in events:
                f.write(self._format_cef(e, cfg) + '\n')
        return {'exported': len(events), 'failed': 0, 'errors': [], 'destination': f'cef://{path}'}

    def _format_syslog(self, e: dict, cfg: SIEMConfig) -> str:
        severity_map = {'info': 6, 'low': 5, 'medium': 4, 'high': 3, 'critical': 2}
        sev = severity_map.get(e.get('severity', 'info'), 6)
        pri = 16 * 8 + sev
        ts = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S%z')
        return f'''<{pri}>1 {ts} {cfg.host_name or 'volscope'} volscope - {e.get('event_type', '')} [volscope@1 case="{cfg.case_name}"] {e.get('event_type', '')}: {e.get('source', '')} - {e.get('description', '')}'''

    def _format_cef(self, e: dict, cfg: SIEMConfig) -> str:
        sev_num = {'info': 1, 'low': 3, 'medium': 5, 'high': 7, 'critical': 9}
        sev = sev_num.get(e.get('severity', 'info'), 1)
        ext = f"src={e.get('source', '')} shost={cfg.host_name or 'volscope'} cs1Label=Plugin cs1={e.get('plugin', '')} cs2Label=Case cs2={cfg.case_name} msg={e.get('description', '')}"
        return f"CEF:0|VolScope|DFIR|2.0|{e.get('event_type', 'event')}|{e.get('event_type', 'event')}|{sev}|{ext}"
__all__ = ['SIEMExporter', 'SIEMConfig', 'EVENT_SEVERITY']
