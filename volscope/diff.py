from __future__ import annotations
import logging
from typing import Any
from volscope.plugins import PluginRegistry
logger = logging.getLogger('volscope.diff')
DIFF_PLUGINS = ['windows.pslist.PsList', 'windows.psscan.PsScan', 'windows.netscan.NetScan', 'windows.malfind.Malfind', 'windows.svcscan.SvcScan']

class DiffEngine:

    def __init__(self):
        self.registry = PluginRegistry()

    def diff(self, baseline: str, infected: str) -> dict:
        from volscope.autodetect import OSDetector
        base_os = OSDetector().detect(baseline).get('os', 'unknown')
        inf_os = OSDetector().detect(infected).get('os', 'unknown')
        plugins_to_diff = DIFF_PLUGINS
        result = {'baseline_dump': baseline, 'infected_dump': infected, 'os_baseline': base_os, 'os_infected': inf_os, 'by_plugin': {}, 'summary': {'total_added': 0, 'total_removed': 0, 'total_modified': 0}}
        for plugin_name in plugins_to_diff:
            base_res = self.registry.run_plugin(plugin_name, baseline)
            inf_res = self.registry.run_plugin(plugin_name, infected)
            diff = self._diff_results(base_res, inf_res, plugin_name)
            result['by_plugin'][plugin_name] = diff
            result['summary']['total_added'] += len(diff['added'])
            result['summary']['total_removed'] += len(diff['removed'])
            result['summary']['total_modified'] += len(diff['modified'])
        return result

    def _diff_results(self, base, inf, plugin_name: str) -> dict:
        col_map_base = {c: i for i, c in enumerate(base.columns)}
        col_map_inf = {c: i for i, c in enumerate(inf.columns)}
        key_col_base = col_map_base.get('PID') or col_map_base.get('Name') or col_map_base.get('Offset') or col_map_base.get('ServiceName') or 0
        key_col_inf = col_map_inf.get('PID') or col_map_inf.get('Name') or col_map_inf.get('Offset') or col_map_inf.get('ServiceName') or 0
        base_keys = {}
        for row in base.rows:
            key = str(row[key_col_base]) if key_col_base < len(row) else ''
            base_keys[key] = row
        inf_keys = {}
        for row in inf.rows:
            key = str(row[key_col_inf]) if key_col_inf < len(row) else ''
            inf_keys[key] = row
        added = [v for k, v in inf_keys.items() if k not in base_keys]
        removed = [v for k, v in base_keys.items() if k not in inf_keys]
        modified = []
        for k, v in inf_keys.items():
            if k in base_keys and base_keys[k] != v:
                modified.append({'key': k, 'baseline': base_keys[k], 'infected': v})
        return {'added': [list(a) for a in added], 'removed': [list(a) for a in removed], 'modified': modified, 'stats': {'added': len(added), 'removed': len(removed), 'modified': len(modified), 'baseline_total': len(base_keys), 'infected_total': len(inf_keys)}}
__all__ = ['DiffEngine']
