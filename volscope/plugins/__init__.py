from __future__ import annotations
from volscope.version import __version__
import abc
import functools
import io
import json
import logging
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Optional
from volscope.parser import MemoryParser, open_parser
logger = logging.getLogger('volscope.plugins')

@dataclass
class PluginMetadata:
    name: str
    description: str
    category: str = 'general'
    os_filter: str | None = None
    dependencies: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    severity: str = 'info'
    timeout_sec: float = 30.0
    version: str = '1.0'
    author: str = 'VolScope Team'
    enabled: bool = True
    requires_kernel_dump: bool = False
    requires_physical_scan: bool = False

@dataclass
class PluginResult:
    plugin_name: str
    dump_path: str
    columns: list[str] = field(default_factory=list)
    rows: list[list[Any]] = field(default_factory=list)
    error: str | None = None
    duration_sec: float = 0.0
    os_detected: str = 'unknown'
    metadata: dict[str, Any] = field(default_factory=dict)
    category: str = 'general'
    severity: str = 'info'
    tags: list[str] = field(default_factory=list)
    timed_out: bool = False
    started_at: float = 0.0
    ended_at: float = 0.0

    def to_dict(self) -> dict:
        return {'plugin_name': self.plugin_name, 'dump_path': self.dump_path, 'columns': self.columns, 'rows': self.rows, 'error': self.error, 'duration_sec': round(self.duration_sec, 3), 'os_detected': self.os_detected, 'metadata': self.metadata, 'category': self.category, 'severity': self.severity, 'tags': self.tags, 'timed_out': self.timed_out, 'started_at': self.started_at, 'ended_at': self.ended_at}

    def to_json(self, indent: int=2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False, default=str)

    def to_csv(self) -> str:
        import csv
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(self.columns)
        for row in self.rows:
            writer.writerow([self._csv_safe(v) for v in row])
        return buf.getvalue()

    def to_table(self, max_rows: int=50) -> str:
        if not self.columns:
            return '(no data)'
        rows = [self.columns] + [list(map(str, r)) for r in self.rows[:max_rows]]
        if len(self.rows) > max_rows:
            rows.append([f'... ({len(self.rows) - max_rows} more rows))'])
        widths = [max((len(str(row[i])) if i < len(row) else 0 for row in rows)) for i in range(len(self.columns))]
        lines = []
        for idx, row in enumerate(rows):
            line = '  '.join((str(row[i]).ljust(widths[i]) if i < len(row) else ' ' * widths[i] for i in range(len(self.columns))))
            lines.append(line)
            if idx == 0:
                lines.append('  '.join(('-' * widths[i] for i in range(len(self.columns)))))
        return '\n'.join(lines)

    def _csv_safe(self, v: Any) -> Any:
        if isinstance(v, (bytes, bytearray)):
            return v.hex()
        if isinstance(v, (set, tuple)):
            return list(v)
        if isinstance(v, (int, float, str, bool, type(None))):
            return v
        return str(v)

    def to_sarif(self) -> dict:
        results = []
        for row in self.rows:
            finding = {'ruleId': self.plugin_name, 'level': self.severity if self.severity in ('error', 'warning', 'note') else 'note', 'message': {'text': ', '.join((f'{c}={v}' for c, v in zip(self.columns, row)))}, 'locations': [{'physicalLocation': {'artifactLocation': {'uri': self.dump_path}}}], 'properties': {'category': self.category, 'tags': self.tags}}
            results.append(finding)
        return {'tool': {'driver': {'name': 'VolScope', 'version': __version__, 'informationUri': 'https://github.com/volscope', 'rules': [{'id': self.plugin_name, 'name': self.plugin_name.split('.')[-1], 'shortDescription': {'text': self.metadata.get('description', '')}}]}}, 'results': results}

class PluginBase(abc.ABC):
    metadata: PluginMetadata = PluginMetadata(name='base', description='Base plugin')

    def __init__(self, parser: MemoryParser, profile: Any=None):
        self.parser = parser
        self.profile = profile
        self.cache: Optional[ReadCache] = None

    @abc.abstractmethod
    def run(self) -> PluginResult:
        raise NotImplementedError

    @classmethod
    def get_metadata(cls) -> PluginMetadata:
        return cls.metadata

class ReadCache:

    def __init__(self, parser: MemoryParser, max_pages: int=4096):
        self.parser = parser
        self.max_pages = max_pages
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self._hits = 0
        self._misses = 0

    def read(self, offset: int, size: int) -> bytes:
        page_size = 4096
        page_idx = offset // page_size
        offset_in_page = offset % page_size
        if offset_in_page + size > page_size:
            if size >= page_size:
                return self.parser.read(offset, size)
            head = self._read_page(page_idx)[offset_in_page:]
            tail = self._read_page(page_idx + 1)[:size - (page_size - offset_in_page)]
            return head + tail
        page = self._read_page(page_idx)
        return page[offset_in_page:offset_in_page + size]

    def _read_page(self, page_idx: int) -> bytes:
        page = self._cache.pop(page_idx, None)
        if page is None:
            self._misses += 1
            page = self.parser.read(page_idx * 4096, 4096)
            if len(self._cache) >= self.max_pages:
                self._cache.popitem(last=False)
        else:
            self._hits += 1
        self._cache[page_idx] = page
        return page

    def read_u8(self, offset: int) -> int:
        return self.read(offset, 1)[0]

    def read_u16(self, offset: int) -> int:
        import struct
        return struct.unpack('<H', self.read(offset, 2))[0]

    def read_u32(self, offset: int) -> int:
        import struct
        return struct.unpack('<I', self.read(offset, 4))[0]

    def read_u64(self, offset: int) -> int:
        import struct
        return struct.unpack('<Q', self.read(offset, 8))[0]

    def invalidate(self) -> None:
        self._cache.clear()

    def stats(self) -> dict:
        total = self._hits + self._misses
        hit_rate = self._hits / total * 100 if total > 0 else 0
        return {'hits': self._hits, 'misses': self._misses, 'hit_rate_pct': round(hit_rate, 2), 'cached_pages': len(self._cache), 'max_pages': self.max_pages}
_PLUGIN_REGISTRY: dict[str, type[PluginBase]] = {}
_PLUGIN_CATEGORIES: dict[str, list[str]] = {}

def register_plugin(cls: type[PluginBase]) -> type[PluginBase]:
    name = cls.metadata.name
    _PLUGIN_REGISTRY[name] = cls
    cat = cls.metadata.category
    if cat not in _PLUGIN_CATEGORIES:
        _PLUGIN_CATEGORIES[cat] = []
    if name not in _PLUGIN_CATEGORIES[cat]:
        _PLUGIN_CATEGORIES[cat].append(name)
    return cls

def discover_plugins() -> None:
    import importlib
    import pkgutil
    from volscope import plugins as plugins_pkg
    for finder, name, is_pkg in pkgutil.iter_modules(plugins_pkg.__path__):
        if name.startswith('_'):
            continue
        try:
            importlib.import_module(f'volscope.plugins.{name}')
        except Exception as e:
            logger.warning(f'Plugin {name} no load done: {e}')

class PluginRegistry:

    def __init__(self, max_workers: int=4, use_cache: bool=True):
        if not _PLUGIN_REGISTRY:
            discover_plugins()
        self._plugins = {k: v for k, v in _PLUGIN_REGISTRY.items() if k != 'base'}
        self._max_workers = max_workers
        self._use_cache = use_cache

    def list_plugins(self, os_filter: str | None=None, category: str | None=None) -> dict[str, str]:
        result: dict[str, str] = {}
        for name, cls in self._plugins.items():
            if os_filter and cls.metadata.os_filter != os_filter:
                continue
            if category and cls.metadata.category != category:
                continue
            result[name] = cls.metadata.description
        return result

    def list_categories(self) -> dict[str, list[str]]:
        return dict(_PLUGIN_CATEGORIES)

    def get_plugin(self, name: str) -> type[PluginBase]:
        if name in self._plugins:
            return self._plugins[name]
        lower_map = {k.lower(): k for k in self._plugins}
        if name.lower() in lower_map:
            return self._plugins[lower_map[name.lower()]]
        for full_name, cls in self._plugins.items():
            if full_name.split('.')[-1] == name:
                return cls
        raise KeyError(f"Plugin '{name}' does not exist")

    def run_plugin(self, name: str, dump_path: str, **kwargs) -> PluginResult:
        start_time = time.time()
        result = PluginResult(plugin_name=name, dump_path=dump_path)
        result.started_at = start_time
        try:
            parser = open_parser(dump_path)
        except FileNotFoundError as e:
            result.error = str(e)
            result.duration_sec = time.time() - start_time
            result.ended_at = time.time()
            return result
        cache = ReadCache(parser) if self._use_cache else None
        try:
            cls = self.get_plugin(name)
            result.category = cls.metadata.category
            result.severity = cls.metadata.severity
            result.tags = cls.metadata.tags[:]
            profile = self._load_profile(name, parser)
            plugin = cls(parser, profile)
            plugin.cache = cache
            timeout = cls.metadata.timeout_sec
            if timeout <= 0:
                r = plugin.run()
                self._merge_result(result, r)
            else:
                with ThreadPoolExecutor(max_workers=1) as ex:
                    future = ex.submit(plugin.run)
                    try:
                        r = future.result(timeout=timeout)
                        self._merge_result(result, r)
                    except FuturesTimeoutError:
                        result.timed_out = True
                        result.error = f'Plugin timeout sau {timeout}s'
                        logger.warning(f'Plugin {name} timed out after {timeout}s')
                    except Exception as e:
                        result.error = f'{type(e).__name__}: {e}'
        except KeyError as e:
            result.error = str(e)
        except Exception as e:
            logger.exception(f'Plugin {name} failed')
            result.error = f'{type(e).__name__}: {e}'
        finally:
            result.duration_sec = time.time() - start_time
            result.ended_at = time.time()
            if cache:
                result.metadata['cache_stats'] = cache.stats()
            parser.close()
        return result

    def _merge_result(self, target: PluginResult, source: PluginResult) -> None:
        target.columns = source.columns
        target.rows = source.rows
        target.error = source.error
        target.os_detected = source.os_detected
        target.metadata.update(source.metadata)

    def _load_profile(self, name: str, parser: MemoryParser) -> Any:
        if name.startswith('windows.'):
            from volscope.windows import WindowsPluginRunner, get_profile_for_build, WindowsProfile
            runner = WindowsPluginRunner(parser)
            kusd = runner.detect_kusd()
            if kusd:
                new_prof = get_profile_for_build(kusd.build_number, 'x64')
                if new_prof:
                    return new_prof
            return WindowsProfile.for_win10_19041_x64()
        elif name.startswith('linux.'):
            from volscope.linux import LinuxProfile
            return LinuxProfile()
        return None

    def run_parallel(self, plugin_names: list[str], dump_path: str, progress_callback: Callable[[str, PluginResult], None] | None=None, max_workers: int | None=None) -> dict[str, PluginResult]:
        workers = max_workers or self._max_workers
        results: dict[str, PluginResult] = {}
        with ThreadPoolExecutor(max_workers=workers) as ex:
            future_to_plugin = {ex.submit(self.run_plugin, name, dump_path): name for name in plugin_names}
            for future in as_completed(future_to_plugin):
                plugin_name = future_to_plugin[future]
                try:
                    r = future.result()
                    results[plugin_name] = r
                    if progress_callback:
                        try:
                            progress_callback(plugin_name, r)
                        except Exception:
                            pass
                except Exception as e:
                    logger.error(f'Plugin {plugin_name} exception: {e}')
                    results[plugin_name] = PluginResult(plugin_name=plugin_name, dump_path=dump_path, error=str(e))
        return results

    def run_with_dependencies(self, plugin_names: list[str], dump_path: str, max_workers: int | None=None) -> dict[str, PluginResult]:
        levels = self._compute_levels(plugin_names)
        results: dict[str, PluginResult] = {}
        for level in levels:
            level_results = self.run_parallel(level, dump_path, max_workers=max_workers)
            results.update(level_results)
        return results

    def _compute_levels(self, plugin_names: list[str]) -> list[list[str]]:
        levels: list[list[str]] = []
        remaining = set(plugin_names)
        done: set[str] = set()
        max_iter = 10
        while remaining and max_iter > 0:
            max_iter -= 1
            current_level = []
            for name in list(remaining):
                try:
                    cls = self.get_plugin(name)
                    deps = cls.metadata.dependencies
                    if all((d in done or d not in plugin_names for d in deps)):
                        current_level.append(name)
                except KeyError:
                    current_level.append(name)
            if not current_level:
                current_level = list(remaining)
            for name in current_level:
                remaining.discard(name)
                done.add(name)
            levels.append(current_level)
        return levels
__all__ = ['PluginResult', 'PluginBase', 'PluginMetadata', 'ReadCache', 'register_plugin', 'discover_plugins', 'PluginRegistry']
