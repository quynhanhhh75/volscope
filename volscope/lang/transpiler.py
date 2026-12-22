from __future__ import annotations
import re
import struct as _struct
from dataclasses import dataclass, field
from typing import Any
TYPE_MAP = {'u8': ('<B', 1), 'u16': ('<H', 2), 'u32': ('<I', 4), 'u64': ('<Q', 8), 'uint8': ('<B', 1), 'uint16': ('<H', 2), 'uint32': ('<I', 4), 'uint64': ('<Q', 8), 'int8': ('<b', 1), 'int16': ('<h', 2), 'int32': ('<i', 4), 'int64': ('<q', 8), 'ptr': ('<I', 4), 'ptr32': ('<I', 4), 'ptr64': ('<Q', 8)}
RE_FN = re.compile('fn\\s+(\\w+)\\s*\\(([^)]*)\\)\\s*(?:->\\s*[\\w\\[\\]\\.]+)?\\s*\\{')
RE_CTRL = re.compile('\\b(if|elif|while)\\s*\\((.+)\\)\\s*\\{')
RE_FOR = re.compile('\\bfor\\s*\\((.+?in\\s+.+?)\\)\\s*\\{')
RE_STRUCT = re.compile('struct\\s+(\\w+)\\s*\\{([^}]*)\\}', re.S)
RE_FIELD = re.compile('(\\w+)\\s+(\\w+)\\s*@\\s*(0x[0-9a-fA-F]+|\\d+)')

@dataclass
class StructField:
    dtype: str
    name: str
    offset: int

@dataclass
class StructDef:
    name: str
    fields: list[StructField] = field(default_factory=list)

    def size(self) -> int:
        end = 0
        for f in self.fields:
            sz = TYPE_MAP.get(f.dtype, ('', 1))[1]
            if f.dtype.startswith('char[') or f.dtype.startswith('bytes['):
                n = int(f.dtype[f.dtype.index('[') + 1:-1])
                sz = n
            end = max(end, f.offset + sz)
        return end

    def to_dict(self) -> dict:
        return {'name': self.name, 'size': self.size(), 'fields': [{'type': f.dtype, 'name': f.name, 'offset': hex(f.offset)} for f in self.fields]}

def strip_comments(code: str) -> str:
    out: list[str] = []
    in_string = False
    quote = ''
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if in_string:
            out.append(ch)
            if ch == '\\\\' and i + 1 < n:
                out.append(code[i + 1])
                i += 2
                continue
            if ch == quote:
                in_string = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_string = True
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == '/' and i + 1 < n and (code[i + 1] == '/'):
            while i < n and code[i] != '\n':
                i += 1
            continue
        if ch == '/' and i + 1 < n and (code[i + 1] == '*'):
            i += 2
            while i + 1 < n and (not (code[i] == '*' and code[i + 1] == '/')):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return ''.join(out)

def parse_structs(source: str) -> dict[str, StructDef]:
    structs: dict[str, StructDef] = {}
    for matches in RE_STRUCT.finditer(strip_comments(source)):
        name, body = (matches.group(1), matches.group(2))
        sd = StructDef(name=name)
        for line in body.splitlines():
            line = line.strip().rstrip(';')
            if not line:
                continue
            fm = RE_FIELD.match(line)
            if fm:
                sd.fields.append(StructField(dtype=fm.group(1), name=fm.group(2), offset=int(fm.group(3), 0)))
        structs[name] = sd
    return structs

def read_struct_from_bytes(sd: StructDef, buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for f in sd.fields:
        if f.dtype.startswith('char[') or f.dtype.startswith('bytes['):
            n = int(f.dtype[f.dtype.index('[') + 1:-1])
            raw = buf[f.offset:f.offset + n]
            out[f.name] = raw.split(b'\x00')[0].decode('latin-1', errors='replace') if f.dtype.startswith('char[') else raw
            continue
        fmt, size = TYPE_MAP.get(f.dtype, ('<I', 4))
        if f.offset + size <= len(buf):
            out[f.name] = _struct.unpack_from(fmt, buf, f.offset)[0]
    return out

def transpile_to_python(code: str) -> str:
    code = strip_comments(code)
    code = re.sub('(plugin|decoder|reverse|profile|meta)\\s+"[^"]+"\\s*\\{[^{}]*\\}', '', code)
    code = RE_STRUCT.sub('', code)
    code = RE_FN.sub(lambda m: f"def {m.group(1)}({re.sub(':\\\\s*[\\\\w\\\\[\\\\]]+', '', m.group(2))}):", code)
    code = re.sub('\\}\\s*else\\s*if\\s*\\((.+)\\)\\s*\\{', 'elif \\1:', code)
    code = re.sub('\\}\\s*else\\s*if\\s+(.+?)\\s*\\{', 'elif \\1:', code)
    code = RE_CTRL.sub(lambda m: f'{m.group(1)} {m.group(2)}:', code)
    code = RE_FOR.sub(lambda m: f'for {m.group(1)}:', code)
    code = re.sub('\\bfor\\s+(\\w+)\\s+in\\s+(.+?):\\s*\\{', 'for \\1 in \\2:', code)
    code = re.sub('\\}\\s*else\\s*\\{', 'else:', code)
    code = code.replace('&&', ' and ').replace('||', ' or ')
    code = re.sub('!(?!=)', ' not ', code)
    code = re.sub('\\blet\\s+', '', code)
    code = re.sub('read_struct<(\\w+)>\\(', lambda m: f"read_struct_t('{m.group(1)}', ", code)
    out: list[str] = []
    indent = 0
    bounce_stack: list[str] = []
    block_re = re.compile('^(if\\b|elif\\b|else\\b|for\\b|while\\b|def\\b|try\\b|except\\b|with\\b|finally\\b)')
    for raw in code.splitlines():
        line = raw.strip().rstrip(';').rstrip()
        if not line:
            continue
        if line.startswith('}'):
            rest = line.lstrip('}')
            n_close = len(line) - len(rest)
            for _ in range(n_close):
                kind = bounce_stack.pop() if bounce_stack else 'block'
                indent = max(0, indent - 1)
                if kind == 'dict':
                    out.append('    ' * indent + '}')
            rest = rest.strip()
            if not rest:
                continue
            line = rest
            if line in ('else {', 'else{', 'else'):
                out.append('    ' * indent + 'else:')
                bounce_stack.append('block')
                indent += 1
                continue
            if line.endswith('{') and (not line.endswith(':')) and block_re.match(line):
                out.append('    ' * indent + line[:-1].rstrip() + ':')
                bounce_stack.append('block')
                indent += 1
                continue
            out.append('    ' * indent + line)
            if line.endswith(':'):
                bounce_stack.append('block')
                indent += 1
            continue
        if line in ('else {', 'else{', 'else'):
            out.append('    ' * indent + 'else:')
            indent += 1
            continue
        if line.endswith('{') and (not line.endswith(':')):
            if block_re.match(line):
                out.append('    ' * indent + line[:-1].rstrip() + ':')
                bounce_stack.append('block')
            else:
                out.append('    ' * indent + line)
                bounce_stack.append('dict')
            indent += 1
            continue
        out.append('    ' * indent + line)
        if line.endswith(':'):
            bounce_stack.append('block')
            indent += 1
    return '\n'.join(out)

def safe_exec(code: str, env: dict[str, Any], filename: str='<vls>') -> None:
    py = transpile_to_python(code)
    try:
        compiled = compile(py, filename, 'exec')
        exec(compiled, env)
    except SyntaxError as e:
        raise SyntaxError(f'VLS syntax error after transpile ({filename}):\n{py[:400]}\n{e}')
__all__ = ['StructDef', 'StructField', 'parse_structs', 'read_struct_from_bytes', 'transpile_to_python', 'safe_exec', 'strip_comments', 'TYPE_MAP']
