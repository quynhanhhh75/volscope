from __future__ import annotations
import json
import logging
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
logger = logging.getLogger('volscope.integrations.crowdstrike')
FALCON_CLOUD_BASE = 'https://api.crowdstrike.com'

@dataclass
class FalconConfig:
    client_id: str
    client_secret: str
    cloud_base: str = FALCON_CLOUD_BASE
    member_cid: str = ''
    request_timeout: int = 30
    verify_tls: bool = True

class FalconClient:

    def __init__(self, config: FalconConfig, dry_run: bool=False):
        self.cfg = config
        self._token: str = ''
        self._token_exp: float = 0.0
        self.dry_run = dry_run

    def _request(self, method: str, path: str, body: dict | None=None, headers: dict | None=None) -> dict:
        url = f'{self.cfg.cloud_base}{path}'
        data = None
        req_headers = {'Accept': 'application/json'}
        if headers:
            req_headers.update(headers)
        if body is not None:
            data = json.dumps(body).encode('utf-8')
            req_headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(url, data=data, method=method, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=self.cfg.request_timeout) as resp:
                payload = resp.read().decode('utf-8', errors='replace')
                return json.loads(payload) if payload else {}
        except urllib.error.HTTPError as e:
            detail = e.read().decode('utf-8', errors='replace')[:500]
            raise RuntimeError(f'Falcon API {method} {path} returned {e.code}: {detail}') from e

    def authenticate(self) -> str:
        if self._token and time.time() < self._token_exp - 60:
            return self._token
        if self.dry_run:
            self._token = 'dry-run-token'
            self._token_exp = time.time() + 1500
            return self._token
        form = f'client_id={self.cfg.client_id}&client_secret={self.cfg.client_secret}'.encode()
        if self.cfg.member_cid:
            form += f'&member_cid={self.cfg.member_cid}'.encode()
        req = urllib.request.Request(f'{self.cfg.cloud_base}/oauth2/token', data=form, method='POST', headers={'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=self.cfg.request_timeout) as resp:
                payload = json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Falcon auth failed: HTTP {e.code} - {e.read().decode(errors='replace')[:300]}") from e
        self._token = payload.get('access_token', '')
        self._token_exp = time.time() + int(payload.get('expires_in', 1800))
        return self._token

    def _authed(self, method: str, path: str, body: dict | None=None) -> dict:
        token = self.authenticate()
        return self._request(method, path, body=body, headers={'Authorization': f'Bearer {token}'})

    def pull_memory_via_rtr(self, aid: str, pid: int=0, command: str='') -> dict:
        if self.dry_run:
            return {'dry_run': True, 'aid': aid, 'batch_id': 'dry-batch', 'commands': [command or f'memdump --pid={pid}'], 'note': 'No real API call in dry_run mode'}
        session = self._authed('POST', '/real-time-response/entities/sessions/v1', body={'device_id': aid, 'queue_offline': False})
        batch_id = ''
        resources = session.get('resources', [])
        if resources:
            batch_id = resources[0].get('session_id', '')
        base_cmd = command or (f'memdump --pid={pid}' if pid else 'memdump')
        result = {'aid': aid, 'session_id': batch_id, 'command': base_cmd, 'note': 'Once the command finishes, download the file via /real-time-response/entities/extracted-files/v1'}
        if batch_id:
            run = self._authed('POST', '/real-time-response/entities/active-responder-command/v1', body={'batch_id': batch_id, 'base_command': 'memdump', 'command_string': base_cmd, 'device_ids': [aid]})
            result['run'] = run
        return result

    def push_iocs_to_falcon(self, iocs: list[dict], action: str='prevent') -> dict:
        if not iocs:
            return {'pushed': 0}
        if self.dry_run:
            return {'dry_run': True, 'pushed': len(iocs), 'iocs': iocs[:10], 'action': action}
        body = {'comment': 'Pushed by VolScope Auto-DFIR', 'indicators': [{'type': i['type'], 'value': i['value'], 'policy': action, 'severity': i.get('severity', 'high'), 'platforms': i.get('platforms', ['windows', 'linux', 'mac'])} for i in iocs]}
        resp = self._authed('POST', '/iocs/entities/indicators/v1', body=body)
        return {'pushed': len(iocs), 'response': resp}

    def contain_host(self, aid: str) -> dict:
        if self.dry_run:
            return {'dry_run': True, 'aid': aid, 'action': 'contain'}
        return self._authed('POST', '/devices/entities/devices-actions/v2', body={'action_name': 'contain', 'device_ids': [aid]})

    def release_host(self, aid: str) -> dict:
        if self.dry_run:
            return {'dry_run': True, 'aid': aid, 'action': 'lift_containment'}
        return self._authed('POST', '/devices/entities/devices-actions/v2', body={'action_name': 'lift_containment', 'device_ids': [aid]})

    def list_detections(self, limit: int=20) -> dict:
        if self.dry_run:
            return {'dry_run': True, 'note': 'Sample detection list in dry_run mode'}
        return self._authed('GET', f'/detects/queries/detects/v1?limit={limit}')

    def detection_details(self, detect_ids: list[str]) -> dict:
        if not detect_ids:
            return {}
        return self._authed('POST', '/detects/entities/summaries/GET/v1', body={'ids': detect_ids})

    def auto_dfir_loop(self, aid: str, volscope_output_dir: str, iocs: list[dict] | None=None, contain: bool=False) -> dict:
        flow: dict = {'aid': aid, 'steps': []}
        rtr = self.pull_memory_via_rtr(aid)
        flow['steps'].append({'step': 'rtr_memdump', 'result': rtr})
        if iocs:
            push = self.push_iocs_to_falcon(iocs)
            flow['steps'].append({'step': 'push_iocs', 'result': push})
        if contain:
            c = self.contain_host(aid)
            flow['steps'].append({'step': 'contain_host', 'result': c})
        flow['volscope_output_dir'] = volscope_output_dir
        return flow

def iocs_from_findings(findings: list[dict]) -> list[dict]:
    out = []
    for f in findings or []:
        detail = f.get('detail', f)
        sha = detail.get('artifact_sha256', '')
        if sha:
            out.append({'type': 'sha256', 'value': sha, 'severity': 'critical'})
        remote = str(detail.get('remote', '') or detail.get('dst', ''))
        if ':' in remote:
            ip = remote.split(':')[0]
            if ip:
                out.append({'type': 'ipv4', 'value': ip, 'severity': 'high'})
        domain = detail.get('domain') or detail.get('c2_urls') or ''
        if domain:
            out.append({'type': 'domain', 'value': str(domain).split(',')[0][:80], 'severity': 'high'})
    return out
__all__ = ['FalconClient', 'FalconConfig', 'iocs_from_findings', 'FALCON_CLOUD_BASE']
