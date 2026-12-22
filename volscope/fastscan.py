from __future__ import annotations
import logging
from typing import Iterator
import numpy as np
logger = logging.getLogger('volscope.fastscan')
CHUNK = 64 * 1024 * 1024

def find_all_numpy(buffer: memoryview | bytes | bytearray, pattern: bytes, max_hits: int=1000000) -> np.ndarray:
    """Vectorized search for all occurrences of `pattern` in `buffer`.

    Builds a boolean vector of first-byte matches, then verifies the rest of
    the pattern via array slicing - no per-byte Python loop.
    """
    n = len(buffer)
    m = len(pattern)
    if m == 0 or n < m:
        return np.array([], dtype=np.int64)
    arr = np.frombuffer(buffer, dtype=np.uint8, count=n, offset=0) if isinstance(buffer, (bytes, bytearray)) else np.frombuffer(buffer, dtype=np.uint8)
    if m == 1:
        return np.flatnonzero(arr == pattern[0]).astype(np.int64)
    candidates = np.flatnonzero(arr[:n - m + 1] == pattern[0])
    if candidates.size == 0:
        return np.array([], dtype=np.int64)
    if m == 2:
        second = arr[candidates + 1] == pattern[1]
        return candidates[second].astype(np.int64)
    for k in range(1, m):
        keep = arr[candidates + k] == pattern[k]
        candidates = candidates[keep]
        if candidates.size == 0:
            return np.array([], dtype=np.int64)
        if candidates.size > max_hits:
            break
    return candidates.astype(np.int64)

def scan_pattern_numpy(parser, pattern: bytes, start: int=0, end: int | None=None, limit: int=100000) -> Iterator[int]:
    """Scan a MemoryParser physical space for `pattern` using numpy matches.

    Reads the dump in CHUNK-byte windows, vector-searches each window, and
    yields physical offsets. Windows overlap by len(pattern)-1 so hits that
    straddle a boundary are not missed.
    """
    if not pattern:
        return
    size = parser.info.size
    max_phys = getattr(parser.info, 'max_physical', 0) or size
    if end is None:
        end = max_phys
    end = min(end, max_phys)
    overlap = len(pattern) - 1
    pos = max(0, start)
    tail = b''
    produced = 0
    while pos < end and produced < limit:
        chunk_end = min(pos + CHUNK, end)
        data = tail + parser.read(pos, chunk_end - pos)
        hits = find_all_numpy(data, pattern)
        base = pos - len(tail)
        for hit in hits.tolist():
            real = base + hit
            if real < start:
                continue
            if real >= end:
                break
            yield real
            produced += 1
            if produced >= limit:
                break
        if chunk_end >= end:
            break
        tail = data[-overlap:] if overlap > 0 else b''
        pos = chunk_end - overlap if overlap > 0 else chunk_end
    return

def string_matches_numpy(parser, pattern: bytes, max_results: int=10000) -> int:
    """Count UTF-16LE and ASCII occurrences of pattern (used by ioc scans)."""
    total = 0
    for _ in scan_pattern_numpy(parser, pattern, limit=max_results):
        total += 1
        if total >= max_results:
            break
    return total
__all__ = ['find_all_numpy', 'scan_pattern_numpy', 'string_matches_numpy', 'CHUNK']
