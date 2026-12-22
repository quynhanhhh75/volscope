import time
import pytest
import numpy as np
from pathlib import Path
from volscope.fastscan import find_all_numpy, scan_pattern_numpy
from volscope.parser import open_parser

def test_find_all_numpy_basic():
    buf = b'abcXXdefabcZZabc'
    hits = find_all_numpy(buf, b'abc')
    assert [int(h) for h in hits] == [0, 8, 13]

def test_find_all_numpy_single_byte():
    hits = find_all_numpy(b'aXaXa', b'a')
    assert list(hits) == [0, 2, 4]

def test_find_all_numpy_no_match():
    assert list(find_all_numpy(b'hello world', b'zzz')) == []

def test_find_all_numpy_short():
    assert list(find_all_numpy(b'ab', b'abc')) == []
    assert list(find_all_numpy(b'', b'abc')) == []

def test_find_all_numpy_overlapping():
    hits = find_all_numpy(b'aaaa', b'aa')
    assert list(hits) == [0, 1, 2]

def _make_dump(path: Path, size: int, needle: bytes, hits: int) -> None:
    data = bytearray(b'\x41' * size)
    step = size // (hits + 1)
    for i in range(1, hits + 1):
        off = i * step
        data[off:off + len(needle)] = needle
    path.write_bytes(bytes(data))

def test_scan_pattern_numpy_hits(tmp_path):
    p = tmp_path / 'bench.raw'
    _make_dump(p, 8 * 1024 * 1024, b'NEEDLE99', 10)
    parser = open_parser(str(p))
    found = list(scan_pattern_numpy(parser, b'NEEDLE99'))
    assert len(found) == 10
    assert all((0 <= f < parser.info.size for f in found))
    parser.close()

def test_scan_pattern_numpy_cross_boundary(tmp_path):
    # needle straddling the 8MB window boundary
    p = tmp_path / 'cross.raw'
    size = 16 * 1024 * 1024
    data = bytearray(b'B' * size)
    off = 64 * 1024 * 1024 // 2 - 3  # would be boundary if chunk were 32MB; craft at 8MB-3
    off = 8 * 1024 * 1024 - 3
    data[off:off + 8] = b'CROSSBND'
    p.write_bytes(bytes(data))
    parser = open_parser(str(p))
    found = list(scan_pattern_numpy(parser, b'CROSSBND'))
    assert found == [off]
    parser.close()

def test_parser_scan_uses_numpy(tmp_path):
    p = tmp_path / 'scan.raw'
    _make_dump(p, 4 * 1024 * 1024, b'VOLS', 5)
    parser = open_parser(str(p))
    hits = list(parser.scan(b'VOLS'))
    assert len(hits) == 5
    parser.close()

def test_parser_scan_start_end(tmp_path):
    p = tmp_path / 'range.raw'
    _make_dump(p, 1024 * 1024, b'PAT', 4)
    parser = open_parser(str(p))
    hits = list(parser.scan(b'PAT', start=0, end=parser.info.size))
    assert len(hits) == 4
    parser.close()

@pytest.mark.slow
def test_numpy_vs_bytes_find_perf(tmp_path):
    size = 64 * 1024 * 1024
    p = tmp_path / 'big.raw'
    _make_dump(p, size, b'PERFNEEDLE', 5)
    parser = open_parser(str(p))
    t0 = time.perf_counter()
    hits_np = list(scan_pattern_numpy(parser, b'PERFNEEDLE'))
    t_np = time.perf_counter() - t0
    t0 = time.perf_counter()
    hits_old = []
    for hit in parser.scan(b'PERFNEEDLE'):
        hits_old.append(hit)
    t_old = time.perf_counter() - t0
    parser.close()
    assert hits_np == hits_old
    assert len(hits_np) == 5
    # numpy path should not be dramatically slower than bytes.find
    assert t_np < t_old * 3 + 1.0
