import sys
import subprocess
from pathlib import Path
import pytest
SAMPLE_DUMP = Path(__file__).parent.parent / 'samples' / 'win10_19041_test.raw'

@pytest.fixture(scope='session')
def dump():
    if SAMPLE_DUMP.exists():
        return SAMPLE_DUMP
    gen = Path(__file__).parent.parent / 'scripts' / 'generate_win10_dump.py'
    subprocess.check_call([sys.executable, str(gen), str(SAMPLE_DUMP)])
    return SAMPLE_DUMP

def test_version_3():
    import volscope
    assert volscope.__version__ == '1.0.0'
    assert volscope.toolkit is not None
    assert volscope.ioc_signatures is not None

def test_extract_strings(dump):
    from volscope import toolkit
    from volscope.parser import open_parser
    p = open_parser(str(dump))
    try:
        strings = toolkit.extract_strings(p, min_len=8, limit=5000)
    finally:
        p.close()
    assert len(strings) > 50
    utf16 = [s for s in strings if s.encoding == 'utf16']
    assert any(('C:\\Windows' in s.text for s in utf16))
    assert all((s.offset >= 0 for s in strings))

def test_extract_strings_grep(dump):
    from volscope import toolkit
    from volscope.parser import open_parser
    p = open_parser(str(dump))
    try:
        strings = toolkit.extract_strings(p, min_len=6, limit=100000)
        malware = [s for s in strings if 'malware' in s.text.lower()]
    finally:
        p.close()
    assert len(malware) >= 1

def test_file_hashes(dump):
    from volscope import toolkit
    h = toolkit.file_hashes(str(dump), ('md5', 'sha256'))
    assert len(h['md5']) == 32
    assert len(h['sha256']) == 64
    import hashlib
    expect = hashlib.md5(Path(str(dump)).read_bytes()).hexdigest()
    assert h['md5'] == expect

def test_region_hashes(dump):
    from volscope import toolkit
    from volscope.parser import open_parser
    p = open_parser(str(dump))
    try:
        h = toolkit.region_hashes(p, 262144, 256, ('md5',))
    finally:
        p.close()
    assert len(h['md5']) == 32

def test_search_pattern(dump):
    from volscope import toolkit
    from volscope.parser import open_parser
    p = open_parser(str(dump))
    try:
        hits = toolkit.search_pattern(p, 'malware', max_hits=100)
        hex_hits = toolkit.search_pattern(p, '48b8414141414141', max_hits=10)
    finally:
        p.close()
    assert len(hits) >= 1
    assert len(hex_hits) >= 1

def test_shannon_entropy_empty(dump):
    from volscope import toolkit
    from volscope.parser import open_parser
    p = open_parser(str(dump))
    try:
        high = list(toolkit.shannon_entropy(p, window=4096))
    finally:
        p.close()
    assert isinstance(high, list)

def test_carve_files(dump):
    from volscope import toolkit
    from volscope.parser import open_parser
    p = open_parser(str(dump))
    try:
        files = toolkit.carve_files(p, max_files=10)
    finally:
        p.close()
    assert isinstance(files, list)

def test_read_virtual(dump):
    from volscope import toolkit
    data = toolkit.read_virtual(str(dump), 18446734727860715564, 24)
    text = data.decode('utf-16-le', errors='ignore')
    assert 'C:\\Windows' in text

def test_read_virtual_dtb_override(dump):
    from volscope import toolkit
    data = toolkit.read_virtual(str(dump), 18446734727860715564, 24, dtb=4096)
    assert b'C' in data

def test_lru_cache_eviction():
    from volscope.plugins import ReadCache

    class FakeParser:

        def __init__(self):
            self.page = b'\x11' * 4096
            self.reads = 0

        def read(self, offset, size):
            self.reads += 1
            return self.page[:size]
    fake = FakeParser()
    cache = ReadCache(fake, max_pages=2)
    cache.read(0, 4)
    cache.read(0, 8)
    assert fake.reads == 1
    cache.read(4096, 4)
    cache.read(8192, 4)
    cache.read(0, 4)
    assert fake.reads == 4
    stats = cache.stats()
    assert stats['hits'] >= 1 and stats['misses'] >= 3

def test_lru_cache_cross_page():
    from volscope.plugins import ReadCache

    class FakeParser:

        def read(self, offset, size):
            return bytes((offset // 256 % 256,)) * size
    cache = ReadCache(FakeParser(), max_pages=16)
    data = cache.read(4090, 12)
    assert len(data) == 12
    assert data[:6] == b'\x00' * 6
    assert data[6:] == b'\x10' * 6

def test_ioc_signatures_load():
    from volscope.ioc_signatures import SIGNATURES, match_page as matches_page
    assert len(SIGNATURES) >= 30
    page = b'This process outn Meterpreter and Mimikatz in memory'
    hits = matches_page(page)
    families = {h['family'] for h in hits}
    assert 'Metasploit' in families or 'Mimikatz' in families

def test_cli_strings(dump, tmp_path):
    result = subprocess.run([sys.executable, '-m', 'volscope', 'strings', str(dump), '--min-len', '8', '--limit', '5'], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0
    assert 'C:\\Windows' in result.stdout

def test_cli_hash(dump):
    result = subprocess.run([sys.executable, '-m', 'volscope', 'hash', str(dump)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0
    assert 'MD5' in result.stdout
    assert 'SHA256' in result.stdout

def test_cli_search(dump):
    result = subprocess.run([sys.executable, '-m', 'volscope', 'search', str(dump), 'malware', '--limit', '3'], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0
    assert 'Found' in result.stdout

def test_cli_read_virt(dump):
    result = subprocess.run([sys.executable, '-m', 'volscope', 'read-virt', str(dump), '0xFFFFF7800000002C', '24'], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0
    assert '43 00 3a 00' in result.stdout

def test_cli_help_lists_new_commands():
    result = subprocess.run([sys.executable, '-m', 'volscope', '--help'], capture_output=True, text=True, timeout=60)
    for cmd in ('strings', 'carve', 'hash', 'entropy', 'search', 'read-virt'):
        assert cmd in result.stdout, f'missing command: {cmd}'

def test_iocscan_real_scan(dump):
    from volscope import VolScope
    vs = VolScope(output_dir='/tmp/volscope_test_v3')
    r = vs.run_plugin('windows.iocscan.IocScan', str(dump))
    assert r.error is None
    assert 'Pattern' in r.columns or len(r.columns) == 5
