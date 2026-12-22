from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from volscope.plugins import PluginResult

class SarifFormatter:
    SARIF_VERSION = '2.1.0'
    SARIF_SCHEMA = 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json'

    def __init__(self):
        self.results: list[dict] = []
        self.rules: dict[str, dict] = {}

    def add_plugin_result(self, result: PluginResult) -> None:
        rule_id = result.plugin_name
        if rule_id not in self.rules:
            self.rules[rule_id] = {'id': rule_id, 'name': rule_id.split('.')[-1], 'shortDescription': {'text': result.metadata.get('description', '') if hasattr(result.metadata, 'get') else ''}, 'fullDescription': {'text': f"Category: {result.category}, Tags: {', '.join(result.tags)}"}, 'defaultSeverity': self._sarif_level(result.severity), 'properties': {'category': result.category, 'tags': result.tags}}
        for row in result.rows:
            finding = {'ruleId': rule_id, 'level': self._sarif_level(result.severity), 'message': {'text': ', '.join((f'{c}={v}' for c, v in zip(result.columns, row)))}, 'locations': [{'physicalLocation': {'artifactLocation': {'uri': result.dump_path}}}], 'properties': {'category': result.category, 'tags': result.tags, 'duration_sec': result.duration_sec}}
            self.results.append(finding)

    def _sarif_level(self, severity: str) -> str:
        return {'info': 'note', 'low': 'note', 'medium': 'warning', 'high': 'error', 'critical': 'error'}.get(severity, 'note')

    def to_dict(self) -> dict:
        return {'$schema': self.SARIF_SCHEMA, 'version': self.SARIF_VERSION, 'runs': [{'tool': {'driver': {'name': 'VolScope', 'version': '3.0.0', 'informationUri': 'https://github.com/volscope', 'rules': list(self.rules.values())}}, 'results': self.results}]}

    def to_json(self, indent: int=2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False, default=str)

    def save(self, path: str) -> str:
        Path(path).write_text(self.to_json(), encoding='utf-8')
        return path

class StixFormatter:
    STIX_VERSION = '2.1'

    def __init__(self, case_name: str='volscope'):
        self.case_name = case_name
        self.observables: list[dict] = []
        self.indicators: list[dict] = []
        self.relationships: list[dict] = []
        self._id_counter = 0

    def add_plugin_result(self, result: PluginResult) -> None:
        for row in result.rows:
            self._id_counter += 1
            obs_id = f'observable--{self._id_counter:08x}'
            obs_type, obs_value = self._infer_observable(result, row)
            if obs_type:
                observable = {'type': 'observed-data', 'id': obs_id, 'created': datetime.now(timezone.utc).isoformat(), 'modified': datetime.now(timezone.utc).isoformat(), 'first_observed': datetime.now(timezone.utc).isoformat(), 'last_observed': datetime.now(timezone.utc).isoformat(), 'number_observed': 1, 'objects_observed': [{'type': obs_type, 'value': obs_value}], 'labels': [result.category] + result.tags}
                self.observables.append(observable)
                if result.severity in ('high', 'critical'):
                    self._id_counter += 1
                    ind_id = f'indicator--{self._id_counter:08x}'
                    indicator = {'type': 'indicator', 'id': ind_id, 'created': datetime.now(timezone.utc).isoformat(), 'modified': datetime.now(timezone.utc).isoformat(), 'name': f'{result.plugin_name}', 'description': ', '.join((f'{c}={v}' for c, v in zip(result.columns, row))), 'pattern': f"[{obs_type}:value = '{obs_value}']", 'pattern_type': 'stix', 'valid_from': datetime.now(timezone.utc).isoformat(), 'labels': [result.category, result.severity] + result.tags}
                    self.indicators.append(indicator)
                    self._id_counter += 1
                    rel_id = f'relationship--{self._id_counter:08x}'
                    self.relationships.append({'type': 'relationship', 'id': rel_id, 'created': datetime.now(timezone.utc).isoformat(), 'modified': datetime.now(timezone.utc).isoformat(), 'relationship_type': 'based-on', 'source_ref': ind_id, 'target_ref': obs_id})

    def _infer_observable(self, result: PluginResult, row: list) -> tuple[str, str]:
        plugin_short = result.plugin_name.split('.')[-1].lower()
        if 'netscan' in plugin_short or 'dns_cache' in plugin_short or 'arp' in plugin_short:
            for col, val in zip(result.columns, row):
                if col.lower() in ('localaddr', 'foreignaddr', 'ipaddress', 'address') and val:
                    return ('ipv4-addr', str(val))
                if col.lower() == 'domain' and val:
                    return ('domain-name', str(val))
        if 'pslist' in plugin_short or 'psscan' in plugin_short:
            for col, val in zip(result.columns, row):
                if col.lower() == 'name' and val:
                    return ('process', str(val))
        if 'dlllist' in plugin_short or 'modules' in plugin_short:
            for col, val in zip(result.columns, row):
                if col.lower() in ('name', 'fullpath') and val:
                    return ('file', str(val))
        return ('x-volscope-finding', ', '.join((f'{c}={v}' for c, v in zip(result.columns, row))))

    def to_dict(self) -> dict:
        return {'type': 'bundle', 'id': f'bundle--{self.case_name}', 'objects': self.observables + self.indicators + self.relationships}

    def to_json(self, indent: int=2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False, default=str)

    def save(self, path: str) -> str:
        Path(path).write_text(self.to_json(), encoding='utf-8')
        return path

class MispFormatter:

    def __init__(self, case_name: str='volscope'):
        self.case_name = case_name
        self.attributes: list[dict] = []
        self._attr_id = 0

    def add_plugin_result(self, result: PluginResult) -> None:
        for row in result.rows:
            self._attr_id += 1
            attr_type, attr_value = self._infer_attribute(result, row)
            self.attributes.append({'id': str(self._attr_id), 'category': result.category, 'type': attr_type, 'value': attr_value, 'comment': f'Detected by {result.plugin_name}', 'tags': [f'volscope:{t}' for t in result.tags] + [f'severity:{result.severity}'], 'to_ids': result.severity in ('high', 'critical')})

    def _infer_attribute(self, result: PluginResult, row: list) -> tuple[str, str]:
        plugin_short = result.plugin_name.split('.')[-1].lower()
        if 'netscan' in plugin_short:
            for col, val in zip(result.columns, row):
                if col.lower() in ('localaddr', 'foreignaddr') and val and (val != '0.0.0.0'):
                    return ('ip-src' if col.lower() == 'localaddr' else 'ip-dst', str(val))
                if col.lower() == 'foreignport' and val:
                    return ('port', str(val))
        if 'dns_cache' in plugin_short:
            for col, val in zip(result.columns, row):
                if col.lower() == 'domain' and val:
                    return ('domain', str(val))
        if 'pslist' in plugin_short:
            for col, val in zip(result.columns, row):
                if col.lower() == 'name' and val:
                    return ('windows-process', str(val))
        if 'dlllist' in plugin_short or 'modules' in plugin_short:
            for col, val in zip(result.columns, row):
                if col.lower() in ('name', 'fullpath') and val:
                    return ('filename', str(val))
        return ('text', ', '.join((f'{c}={v}' for c, v in zip(result.columns, row))))

    def to_dict(self) -> dict:
        return {'Event': {'info': f'VolScope analysis - {self.case_name}', 'date': datetime.now(timezone.utc).strftime('%Y-%m-%d'), 'threat_level_id': '3', 'analysis': '2', 'published': True, 'Attribute': self.attributes}}

    def to_json(self, indent: int=2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False, default=str)

    def save(self, path: str) -> str:
        Path(path).write_text(self.to_json(), encoding='utf-8')
        return path
__all__ = ['SarifFormatter', 'StixFormatter', 'MispFormatter']
