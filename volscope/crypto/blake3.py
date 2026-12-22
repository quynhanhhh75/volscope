from __future__ import annotations
import struct
IV = (1779033703, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635, 1541459225)
CHUNK_START = 1 << 0
CHUNK_END = 1 << 1
PARENT = 1 << 2
ROOT = 1 << 3
KEYED = 1 << 4
DERIVE_KEY = 1 << 5
BLOCK_LEN = 64
CHUNK_LEN = 1024
OUT_LEN = 32
MASK32 = 4294967295
MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)

def _rotr(x: int, n: int) -> int:
    return (x >> n | x << 32 - n) & MASK32

def _g(s: list, a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = s[a] + s[b] + mx & MASK32
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = s[c] + s[d] & MASK32
    s[b] = _rotr(s[b] ^ s[c], 12)
    s[a] = s[a] + s[b] + my & MASK32
    s[d] = _rotr(s[d] ^ s[a], 8)
    s[c] = s[c] + s[d] & MASK32
    s[b] = _rotr(s[b] ^ s[c], 7)

def _round(s: list, m: tuple) -> None:
    _g(s, 0, 4, 8, 12, m[0], m[1])
    _g(s, 1, 5, 9, 13, m[2], m[3])
    _g(s, 2, 6, 10, 14, m[4], m[5])
    _g(s, 3, 7, 11, 15, m[6], m[7])
    _g(s, 0, 5, 10, 15, m[8], m[9])
    _g(s, 1, 6, 11, 12, m[10], m[11])
    _g(s, 2, 7, 8, 13, m[12], m[13])
    _g(s, 3, 4, 9, 14, m[14], m[15])

def _permute(m: list) -> None:
    m[:] = [m[i] for i in MSG_PERMUTATION]

def _compress(cv: tuple, block_words: tuple, counter: int, block_len: int, flags: int) -> list:
    state = [cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], IV[0], IV[1], IV[2], IV[3], counter & MASK32, counter >> 32 & MASK32, block_len, flags]
    m = list(block_words)
    for i in range(7):
        _round(state, m)
        if i < 6:
            _permute(m)
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state

def _words(block: bytes) -> tuple:
    return struct.unpack('<16I', block.ljust(BLOCK_LEN, b'\x00')[:BLOCK_LEN])

class _Output:
    __slots__ = ('input_cv', 'block_words', 'counter', 'block_len', 'flags')

    def __init__(self, input_cv: tuple, block_words: tuple, counter: int, block_len: int, flags: int):
        self.input_cv = input_cv
        self.block_words = block_words
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self) -> tuple:
        st = _compress(self.input_cv, self.block_words, self.counter, self.block_len, self.flags)
        return tuple(st[:8])

    def root_bytes(self, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            st = _compress(self.input_cv, self.block_words, counter, self.block_len, self.flags | ROOT)
            out.extend(struct.pack('<16I', *st))
            counter += 1
        return bytes(out[:length])

class _ChunkState:

    def __init__(self, key_words: tuple, chunk_counter: int, flags: int):
        self.cv = key_words
        self.chunk_counter = chunk_counter
        self.flags = flags
        self.block = bytearray()
        self.blocks_compressed = 0

    def length(self) -> int:
        return self.blocks_compressed * BLOCK_LEN + len(self.block)

    def update(self, data: bytes) -> None:
        while data:
            if len(self.block) == BLOCK_LEN:
                st = _compress(self.cv, _words(bytes(self.block)), self.chunk_counter, BLOCK_LEN, self.flags | (CHUNK_START if self.blocks_compressed == 0 else 0))
                self.cv = tuple(st[:8])
                self.blocks_compressed += 1
                self.block = bytearray()
            take = min(BLOCK_LEN - len(self.block), len(data))
            self.block.extend(data[:take])
            data = data[take:]

    def output(self) -> _Output:
        flags = self.flags | (CHUNK_START if self.blocks_compressed == 0 else 0) | CHUNK_END
        return _Output(self.cv, _words(bytes(self.block)), self.chunk_counter, len(self.block), flags)

def _parent_output(left_cv: tuple, right_cv: tuple, key_words: tuple, flags: int) -> _Output:
    words = struct.pack('<16I', *left_cv, *right_cv)
    return _Output(key_words, _words(words), 0, BLOCK_LEN, PARENT | flags)

class Blake3:

    def __init__(self, key: bytes | None=None, derive_key_context: str | None=None):
        if key is not None and derive_key_context is not None:
            raise ValueError('Cannot use both key and derive_key_context')
        if key is not None:
            if len(key) != 32:
                raise ValueError('BLAKE3 key must be 32 bytes')
            self._key_words = struct.unpack('<8I', key)
            self._flags = KEYED
        elif derive_key_context is not None:
            ctx = Blake3()
            ctx.update(b'BLAKE3 2019-12-27 16:27:42 derive_key context: ')
            ctx.update(derive_key_context.encode('utf-8'))
            self._key_words = struct.unpack('<8I', ctx.finalize(32))
            self._flags = DERIVE_KEY
        else:
            self._key_words = IV
            self._flags = 0
        self._chunk = _ChunkState(self._key_words, 0, self._flags)
        self._cv_stack: list[tuple] = []
        self._chunk_counter = 0

    def _add_chunk_cv(self, new_output: _Output, total_chunks: int) -> None:
        merged = new_output
        count = total_chunks
        while count & 1 == 0:
            left = self._cv_stack.pop()
            merged = _parent_output(left.chaining_value(), merged.chaining_value(), self._key_words, self._flags)
            count >>= 1
        self._cv_stack.append(merged)

    def update(self, data: bytes) -> 'Blake3':
        while data:
            if self._chunk.length() == CHUNK_LEN:
                out = self._chunk.output()
                self._chunk_counter += 1
                self._chunk = _ChunkState(self._key_words, self._chunk_counter, self._flags)
                self._add_chunk_cv(out, self._chunk_counter)
            take = min(CHUNK_LEN - self._chunk.length(), len(data))
            self._chunk.update(data[:take])
            data = data[take:]
        return self

    def finalize(self, length: int=32) -> bytes:
        merged = self._chunk.output()
        for node in reversed(self._cv_stack):
            merged = _parent_output(node.chaining_value(), merged.chaining_value(), self._key_words, self._flags)
        return merged.root_bytes(length)

    def hexdigest(self, length: int=32) -> str:
        return self.finalize(length).hex()

def blake3_hex(data: bytes, length: int=32) -> str:
    return Blake3().update(data).hexdigest(length)

def blake3_file(path: str, length: int=32, block_size: int=1 << 20) -> str:
    h = Blake3()
    with open(path, 'rb') as fh:
        while True:
            block = fh.read(block_size)
            if not block:
                break
            h.update(block)
    return h.finalize(length).hex()
try:
    import blake3 as _wheel_blake3
    _WHEEL_OK = True
except Exception:
    _wheel_blake3 = None
    _WHEEL_OK = False

def blake3_fast(data: bytes, length: int=32) -> bytes:
    if _WHEEL_OK:
        return _wheel_blake3.blake3(data).digest(length)
    return Blake3().update(data).finalize(length)
__all__ = ['Blake3', 'blake3_hex', 'blake3_file', 'blake3_fast']
