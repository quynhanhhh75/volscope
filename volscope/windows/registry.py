from __future__ import annotations
import logging
import struct
from dataclasses import dataclass, field
from typing import Iterator, Optional
from volscope.parser import MemoryParser
logger = logging.getLogger('volscope.windows.registry')
HIVE_HEADER_SIZE = 4096
HBIN_MAGIC = b'hbin'

@dataclass
class RegValue:
    name: str
    vtype: int
    data: bytes
    VT_NAMES = {0: 'REG_NONE', 1: 'REG_SZ', 2: 'REG_EXPAND_SZ', 3: 'REG_BINARY', 4: 'REG_DWORD', 5: 'REG_DWORD_BIG_ENDIAN', 7: 'REG_MULTI_SZ', 11: 'REG_QWORD'}

    def as_str(self) -> str:
        try:
            if self.vtype in (1, 2):
                return self.data.decode('utf-16-le', errors='replace').rstrip('\x00')
            if self.vtype == 4 and len(self.data) >= 4:
                return str(struct.unpack_from('<I', self.data)[0])
            if self.vtype == 11 and len(self.data) >= 8:
                return str(struct.unpack_from('<Q', self.data)[0])
            if self.vtype == 7:
                parts = self.data.decode('utf-16-le', errors='replace').split('\x00')
                return ', '.join((p for p in parts if p))
        except Exception:
            pass
        return self.data[:64].hex() if self.data else ''

    def type_name(self) -> str:
        return self.VT_NAMES.get(self.vtype, f'TYPE_{self.vtype}')

    def to_dict(self) -> dict:
        return {'name': self.name, 'type': self.type_name(), 'value': self.as_str()}

@dataclass
class RegKey:
    name: str
    path: str
    cell_offset: int
    parent: int
    subkey_count: int
    timestamp: int = 0

def _cell_iter(hive_data: bytes, start: int, end: int) -> Iterator[tuple[int, int, bytes]]:
    pos = start
    while pos + 4 <= end:
        size = struct.unpack_from('<i', hive_data, pos)[0]
        if size == 0:
            break
        step = abs(size)
        if step < 4 or pos + step > end:
            break
        if size < 0:
            yield (pos, step, hive_data[pos + 4:pos + step])
        pos += step

class HiveParser:

    def __init__(self, data: bytes, name: str=''):
        self.data = data
        self.name = name
        self.root_cell = 0
        self.valid = False
        if len(data) >= HIVE_HEADER_SIZE + 64 and data[:4] == b'regf':
            self.root_cell = struct.unpack_from('<I', data, 36)[0]
            self.valid = True

    def _abs(self, hive_offset: int) -> int:
        return HIVE_HEADER_SIZE + hive_offset - 4 if False else HIVE_HEADER_SIZE + hive_offset

    def _cell_data(self, hive_offset: int) -> Optional[bytes]:
        pos = HIVE_HEADER_SIZE + hive_offset
        if pos + 4 > len(self.data):
            return None
        size = struct.unpack_from('<i', self.data, pos)[0]
        if size >= 0 or pos - size > len(self.data):
            return None
        return self.data[pos + 4:pos - size]

    def _read_key_node(self, hive_offset: int) -> Optional[dict]:
        data = self._cell_data(hive_offset)
        if data is None or len(data) < 80 or data[:2] != b'nk':
            return None
        flags = struct.unpack_from('<H', data, 2)[0]
        timestamp = struct.unpack_from('<Q', data, 4)[0]
        parent = struct.unpack_from('<I', data, 16)[0]
        subkey_count = struct.unpack_from('<I', data, 20)[0]
        subkey_list = struct.unpack_from('<I', data, 28)[0]
        name_len = struct.unpack_from('<H', data, 88)[0]
        name_raw = data[96:96 + min(name_len, 512)]
        if flags & 32:
            name = name_raw.decode('latin-1', errors='replace').rstrip('\x00')
        else:
            try:
                name = name_raw.decode('utf-16-le', errors='replace').rstrip('\x00')
            except Exception:
                name = ''
        return {'offset': hive_offset, 'name': name, 'flags': flags, 'timestamp': timestamp, 'parent': parent, 'subkey_count': subkey_count, 'subkey_list': subkey_list}

    def _subkey_offsets(self, list_offset: int) -> list[int]:
        if not list_offset:
            return []
        data = self._cell_data(list_offset)
        if data is None or len(data) < 4:
            return []
        sig = data[:2]
        offsets: list[int] = []
        if sig in (b'lf', b'lh'):
            count = struct.unpack_from('<H', data, 2)[0]
            for i in range(count):
                base = 4 + i * 8
                if base + 4 > len(data):
                    break
                offsets.append(struct.unpack_from('<I', data, base)[0])
        elif sig == b'li':
            count = struct.unpack_from('<H', data, 2)[0]
            for i in range(count):
                base = 4 + i * 4
                if base + 4 > len(data):
                    break
                offsets.append(struct.unpack_from('<I', data, base)[0])
        elif sig == b'ri':
            count = struct.unpack_from('<H', data, 2)[0]
            for i in range(count):
                base = 4 + i * 4
                if base + 4 > len(data):
                    break
                inner = struct.unpack_from('<I', data, base)[0]
                offsets.extend(self._subkey_offsets(inner))
        return offsets

    def _values(self, key_data: dict) -> list[RegValue]:
        vals = []
        data = self._cell_data(key_data['offset'])
        if data is None or len(data) < 96:
            return vals
        val_count = struct.unpack_from('<I', data, 36)[0]
        val_list = struct.unpack_from('<I', data, 40)[0]
        if not val_count or not val_list or val_count > 65535:
            return vals
        lst = self._cell_data(val_list)
        if lst is None:
            return vals
        for i in range(val_count):
            base = i * 4
            if base + 4 > len(lst):
                break
            voff = struct.unpack_from('<I', lst, base)[0]
            vd = self._cell_data(voff)
            if vd is None or len(vd) < 20 or vd[:2] != b'vk':
                continue
            name_len = struct.unpack_from('<H', vd, 2)[0]
            data_len = struct.unpack_from('<I', vd, 4)[0]
            data_off = struct.unpack_from('<I', vd, 8)[0]
            vtype = struct.unpack_from('<I', vd, 12)[0]
            if name_len == 0:
                vname = '(Default)'
            else:
                vname = vd[20:20 + min(name_len, 512)]
                vname = vname.decode('latin-1', errors='replace')
            payload = b''
            if data_len & 2147483648:
                size = data_len & 2147483647
                payload = vd[8:8 + min(size, 4)]
            elif data_off and data_len:
                payload = self._cell_data(data_off) or b''
                if data_len <= len(payload):
                    payload = payload[:data_len]
            vals.append(RegValue(name=vname, vtype=vtype, data=payload))
        return vals

    def walk_keys(self, path: str='') -> Iterator[dict]:
        root = self._read_key_node(self.root_cell)
        if root is None:
            return
        stack = [(self.root_cell, path)]
        while stack:
            off, cur_path = stack.pop()
            node = self._read_key_node(off)
            if node is None:
                continue
            full = f"{cur_path}\\{node['name']}" if cur_path else node['name']
            yield {'path': full, 'name': node['name'], 'subkeys': node['subkey_count'], 'timestamp': node['timestamp']}
            for sub in self._subkey_offsets(node['subkey_list']):
                stack.append((sub, full))

    def get_key(self, path: str) -> Optional[dict]:
        parts = [p for p in path.replace('/', '\\').split('\\') if p]
        node = self._read_key_node(self.root_cell)
        if node is None:
            return None
        cur_path = node['name']
        for want in parts:
            if want.lower() == node['name'].lower():
                continue
            found = None
            for sub in self._subkey_offsets(node['subkey_list']):
                sub_node = self._read_key_node(sub)
                if sub_node and sub_node['name'].lower() == want.lower():
                    found = sub_node
                    break
            if found is None:
                return None
            node = found
            cur_path += f"\\{node['name']}"
        return {'node': node, 'values': self._values(node), 'path': cur_path}

    def print_key(self, path: str) -> str:
        got = self.get_key(path)
        if got is None:
            return f'Key does not exist: {path}'
        lines = [f"[{got['path']}]"]
        for v in got['values']:
            lines.append(f'  {v.name:<32} {v.type_name():<16} {v.as_str()[:120]}')
        return '\n'.join(lines)

    def list_subkeys(self, path: str) -> list[str]:
        got = self.get_key(path)
        if got is None:
            return []
        out = []
        for sub in self._subkey_offsets(got['node']['subkey_list']):
            sub_node = self._read_key_node(sub)
            if sub_node:
                out.append(sub_node['name'])
        return out

class HiveListEngine:
    SIGS = (b'cm11', b'cm10', b'cm09')
    REG_PATHS = ('\\REGISTRY\\MACHINE\\', '\\REGISTRY\\USER\\')

    def __init__(self, parser: MemoryParser):
        self.parser = parser

    def run(self) -> list[dict]:
        hives: dict[str, dict] = {}
        for sig in self.SIGS:
            for off in self.parser.scan(sig, start=0):
                hive = self._inspect_cmhive(off)
                if hive and hive['full_path'] and (hive['full_path'] not in hives):
                    hives[hive['full_path']] = hive
        if not hives:
            return sorted(self._via_regpath_strings(), key=lambda h: h['full_path'])
        return sorted(hives.values(), key=lambda h: h['full_path'])

    def _inspect_cmhive(self, sig_off: int) -> dict | None:
        for base_delta in range(0, 1024, 8):
            cand = sig_off - base_delta
            for ptr_delta in range(0, 256, 4):
                ptr = self.parser.read_u32(cand + ptr_delta)
                if not 4096 < ptr < self.parser.info.max_physical:
                    continue
                if self.parser.read(ptr, 4) == b'regf':
                    path = self._find_hive_name(cand)
                    if path:
                        return {'signature_offset': hex(sig_off), 'base_block': hex(ptr), 'full_path': path, 'source': 'CMHIVE scan'}
        return None

    def _find_hive_name(self, base: int) -> str:
        for name_off in range(16, 768, 4):
            length = self.parser.read_u16(base + name_off)
            buf = self.parser.read_u32(base + name_off + 4)
            if 8 <= length <= 512 and 4096 < buf < self.parser.info.max_physical:
                raw = self.parser.read(buf, length)
                if len(raw) % 2:
                    continue
                try:
                    s = raw.decode('utf-16-le', errors='replace')
                except Exception:
                    continue
                if s.startswith('\\REGISTRY\\'):
                    return s
        return ''

    def _via_regpath_strings(self) -> list[dict]:
        hives = []
        for prefix in self.REG_PATHS:
            needle = prefix.encode('utf-16-le')
            pos = 0
            found = 0
            while found < 64:
                try:
                    idx = self.parser._mmap.find(needle, pos) if self.parser._mmap is not None else -1
                except (ValueError, TypeError):
                    break
                if idx < 0:
                    break
                pos = idx + 2
                end = idx
                while end + 2 < self.parser.info.size and end - idx < 300:
                    if self.parser.read(end, 2) == b'\x00\x00':
                        break
                    end += 2
                raw = self.parser.read(idx, end - idx)
                try:
                    path = raw.decode('utf-16-le', errors='replace')
                except Exception:
                    continue
                if path and len(path) < 300 and ('\\' in path):
                    hives.append({'full_path': path, 'base_block': '', 'source': 'string scan', 'signature_offset': hex(idx)})
                    found += 1
        return hives
__all__ = ['HiveParser', 'HiveListEngine', 'RegKey', 'RegValue']
