from __future__ import annotations
import struct
import zlib as _zlib
try:
    from Crypto.Cipher import AES as _pycryptodome_aes
    _HAS_CRYPTO = True
except Exception:
    _HAS_CRYPTO = False
try:
    from cryptography.hazmat.primitives.ciphers import Cipher as _hc_cipher, algorithms as _hc_algos, modes as _hc_modes
    _HAS_HAZMAT = True
except Exception:
    _HAS_HAZMAT = False

def xor(data: bytes, key: bytes) -> bytes:
    if isinstance(key, int):
        key = bytes([key & 255])
    if not key:
        return data
    klen = len(key)
    return bytes((b ^ key[i % klen] for i, b in enumerate(data)))

def rc4(data: bytes, key: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = j + S[i] + key[i % len(key)] & 255
        S[i], S[j] = (S[j], S[i])
    out = bytearray()
    i = j = 0
    for byte in data:
        i = i + 1 & 255
        j = j + S[i] & 255
        S[i], S[j] = (S[j], S[i])
        out.append(byte ^ S[S[i] + S[j] & 255])
    return bytes(out)
_SBOX = _INV_SBOX = None

def _require_cipher_lib() -> None:
    if not (_HAS_CRYPTO or _HAS_HAZMAT):
        raise RuntimeError('pycryptodome or cryptography required for AES (pip install pycryptodome)')

def aes_cbc(data: bytes, key: bytes, iv: bytes) -> bytes:
    _require_cipher_lib()
    pad = -len(data) % 16
    padded = data + b'\x00' * pad
    if _HAS_CRYPTO:
        dec = _pycryptodome_aes.new(key, _pycryptodome_aes.MODE_CBC, iv)
        return dec.decrypt(padded)[:len(data)]
    c = _hc_cipher(_hc_algos.AES(key), _hc_modes.CBC(iv))
    return c.decryptor().update(padded)[:len(data)]

def aes_ctr(data: bytes, key: bytes, nonce: bytes) -> bytes:
    _require_cipher_lib()
    full_nonce = nonce[:16].ljust(16, b'\x00') if len(nonce) >= 16 else nonce[:12] + b'\x00' + int(1).to_bytes(3, 'big')
    full_nonce = full_nonce[:16]
    if _HAS_CRYPTO:
        ctr = _pycryptodome_aes.new(key, _pycryptodome_aes.MODE_CTR, nonce=full_nonce[:8], initial_value=full_nonce[8:])
        return ctr.decrypt(data)
    from cryptography.hazmat.primitives.ciphers import Cipher as _C, algorithms as _A, modes as _M
    from cryptography.hazmat.primitives.ciphers import modes as _modes
    ctr_mode = _modes.CTR(full_nonce)
    return _C(_A.AES(key), ctr_mode).decryptor().update(data)

def chacha20(data: bytes, key: bytes, nonce: bytes, counter: int=0) -> bytes:

    def rotl(x, n):
        return (x << n | x >> 32 - n) & 4294967295

    def qr(state, a, b, c, d):
        state[a] = state[a] + state[b] & 4294967295
        state[d] ^= state[a]
        state[d] = rotl(state[d], 16)
        state[c] = state[c] + state[d] & 4294967295
        state[b] ^= state[c]
        state[b] = rotl(state[b], 12)
        state[a] = state[a] + state[b] & 4294967295
        state[d] ^= state[a]
        state[d] = rotl(state[d], 8)
        state[c] = state[c] + state[d] & 4294967295
        state[b] ^= state[c]
        state[b] = rotl(state[b], 7)
    consts = (1634760805, 857760878, 2036477234, 1797285236)
    kw = struct.unpack('<8I', key)
    nw = struct.unpack('<3I', nonce[:12])
    out = bytearray()
    block_count = counter
    for i in range(0, len(data), 64):
        state = list(consts) + list(kw) + [block_count] + list(nw)
        working = state[:]
        for _ in range(10):
            qr(working, 0, 4, 8, 12)
            qr(working, 1, 5, 9, 13)
            qr(working, 2, 6, 10, 14)
            qr(working, 3, 7, 11, 15)
            qr(working, 0, 5, 10, 15)
            qr(working, 1, 6, 11, 12)
            qr(working, 2, 7, 8, 13)
            qr(working, 3, 4, 9, 14)
        ks = struct.pack('<16I', *[a + b & 4294967295 for a, b in zip(working, state)])
        chunk = data[i:i + 64]
        out.extend(bytes((a ^ b for a, b in zip(chunk, ks))))
        block_count += 1
    return bytes(out)

def lznt1(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(data):
        header = data[pos]
        pos += 1
        if header & 128:
            length = (header & 15) + 3
            off = header >> 4 & 15
            if off == 15:
                off = 4095 + data[pos]
                pos += 1
            back = len(out) - (off + 1)
            for _ in range(length):
                if back < 0:
                    break
                out.append(out[back])
                back += 1
        elif header & 64:
            size = (header & 63) + 1
            out.extend(data[pos:pos + size])
            pos += size
        else:
            size = (header & 63) + 1
            out.extend(data[pos:pos + size])
            pos += size
    return bytes(out)

def zlib_decompress(data: bytes) -> bytes:
    return _zlib.decompress(data)

def zlib_inflate_raw(data: bytes) -> bytes:
    return _zlib.decompressobj(-15).decompress(data)

def rotate_xor_counter(data: bytes, seed: int) -> bytes:
    k = seed & 4294967295
    out = bytearray()
    for b in data:
        dec = (b ^ k & 255) & 255
        out.append(dec)
        k = (k >> 8 | (k & 255) << 24) + 4919 & 4294967295
    return bytes(out)
__all__ = ['xor', 'rc4', 'aes_cbc', 'aes_ctr', 'chacha20', 'lznt1', 'zlib_decompress', 'zlib_inflate_raw', 'rotate_xor_counter']
