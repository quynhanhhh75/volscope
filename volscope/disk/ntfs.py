from __future__ import annotations
import logging
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional
logger = logging.getLogger('volscope.disk.ntfs')
FILE_MAGIC = b'FILE'
ATTR_FILE_NAME = 48
ATTR_DATA = 128
ATTR_INDEX_ROOT = 144
ATTR_STOP = 4294967295

@dataclass
class PartitionInfo:
    index: int
    boot_offset: int
    fs_type: str
    label: str = ''
    total_bytes: int = 0
    mft_offset: int = 0
    mft_record_size: int = 1024
    cluster_size: int = 4096

    def to_dict(self) -> dict:
        return {'index': self.index, 'offset': hex(self.boot_offset), 'fs': self.fs_type, 'label': self.label, 'total_bytes': self.total_bytes, 'cluster_size': self.cluster_size}

@dataclass
class MftRecord:
    record_number: int
    parent_number: int
    name: str
    is_dir: bool
    is_deleted: bool
    file_size: int
    data_offset: int = 0
    attributes: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {'record': self.record_number, 'parent': self.parent_number, 'name': self.name, 'dir': self.is_dir, 'deleted': self.is_deleted, 'size': self.file_size}

def find_partitions(image_path: str) -> list[PartitionInfo]:
    parts = []
    size = Path(image_path).stat().st_size
    with open(image_path, 'rb') as fh:
        mbr = fh.read(512)
        if len(mbr) < 512 or mbr[510:512] != b'U\xaa':
            return parts
        for i in range(4):
            entry = mbr[446 + i * 16:446 + i * 16 + 16]
            ptype = entry[4]
            lba = struct.unpack_from('<I', entry, 8)[0]
            sectors = struct.unpack_from('<I', entry, 12)[0]
            if lba == 0 or sectors == 0:
                continue
            fs = 'unknown'
            if ptype in (7, 11, 12, 14):
                boot_offset = lba * 512
                fh.seek(boot_offset)
                boot = fh.read(512)
                if len(boot) >= 512:
                    if boot[3:11] == b'NTFS    ':
                        fs = 'NTFS'
                    elif ptype in (11, 12):
                        fs = 'FAT32'
                    elif boot[3:8] == b'FAT16':
                        fs = 'FAT16'
            parts.append(PartitionInfo(index=i, boot_offset=boot_offset, fs_type=fs, total_bytes=sectors * 512))
    return parts

class NtfsImage:

    def __init__(self, image_path: str, partition: PartitionInfo | None=None, verbose: bool=False):
        self.path = Path(image_path)
        self.verbose = verbose
        if partition is None:
            cands = [p for p in find_partitions(image_path) if p.fs_type == 'NTFS']
            if not cands:
                raise ValueError('No NTFS partition in the disk image')
            partition = cands[0]
        self.part = partition
        self._fh = open(self.path, 'rb')
        self._parse_boot()
        self.records: dict[int, MftRecord] = {}
        self._mft_data_cache: bytes = b''

    def _parse_boot(self) -> None:
        self._fh.seek(self.part.boot_offset)
        boot = self._fh.read(512)
        if boot[3:11] != b'NTFS    ':
            raise ValueError('First selected partition is not NTFS')
        bytes_per_sector = struct.unpack_from('<H', boot, 11)[0]
        sectors_per_cluster = boot[13]
        self.part.cluster_size = bytes_per_sector * sectors_per_cluster
        mft_cluster = struct.unpack_from('<q', boot, 48)[0]
        mft_rec_raw = struct.unpack_from('<b', boot, 64)[0]
        if mft_rec_raw > 0:
            self.part.mft_record_size = mft_rec_raw * self.part.cluster_size
        else:
            self.part.mft_record_size = 1 << 256 - (mft_rec_raw & 255)
        if not 128 <= self.part.mft_record_size <= 4096:
            self.part.mft_record_size = 1024
        self.part.mft_offset = self.part.boot_offset + mft_cluster * self.part.cluster_size
        logger.debug(f'NTFS: cluster={self.part.cluster_size} mft@{self.part.mft_offset:#x} record={self.part.mft_record_size}')

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass

    def read(self, offset: int, size: int) -> bytes:
        self._fh.seek(offset)
        return self._fh.read(size)

    def parse_runlist(self, runlist: bytes) -> list[tuple[int, int]]:
        runs = []
        pos = 0
        lcn = 0
        while pos < len(runlist):
            header = runlist[pos]
            if header == 0:
                break
            len_size = header & 15
            off_size = header >> 4 & 15
            pos += 1
            if len_size == 0 or pos + len_size > len(runlist):
                break
            length = int.from_bytes(runlist[pos:pos + len_size], 'little')
            pos += len_size
            if off_size:
                raw = runlist[pos:pos + off_size]
                offset = int.from_bytes(raw, 'little', signed=True)
                pos += off_size
                lcn += offset
                runs.append((lcn, length))
            else:
                runs.append((None, length))
        return runs

    def _load_mft_data(self, max_records: int=0) -> None:
        self._fh.seek(self.part.mft_offset)
        boot_mft_entry = self._fh.read(self.part.mft_record_size)
        if boot_mft_entry[:4] != FILE_MAGIC:
            raise ValueError('Invalid $MFT record')
        runlist = self._extract_runlist(boot_mft_entry, ATTR_DATA)
        runs = self.parse_runlist(runlist)
        record_size = self.part.mft_record_size
        limit = max_records if max_records else 1 << 40
        pos = 0
        for lcn, length in runs:
            if pos >= limit:
                break
            if lcn is None:
                continue
            phys = self.part.boot_offset + lcn * self.part.cluster_size
            span_bytes = length * self.part.cluster_size
            span_records = span_bytes // record_size
            n = min(span_records, limit - pos)
            if n <= 0:
                continue
            data = self.read(phys, n * record_size)
            self._parse_record_batch(data, pos, n, record_size)
            pos += n
        self._records_parsed = pos

    def _read_mft_span(self, runs: list, start_record: int, count: int, record_size: int) -> bytes:
        out = bytearray()
        records_per_cluster = self.part.cluster_size // record_size
        cur_record = 0
        for lcn, length in runs:
            if lcn is None:
                cur_record += length * records_per_cluster
                continue
            run_records = length * records_per_cluster
            if cur_record + run_records <= start_record:
                cur_record += run_records
                continue
            from_rec = max(0, start_record - cur_record)
            to_rec = min(run_records, start_record + count - cur_record)
            base = self.part.boot_offset + lcn * self.part.cluster_size + from_rec % records_per_cluster * record_size
            take_bytes = (to_rec - from_rec) * record_size
            out.extend(self.read(base, take_bytes))
            cur_record += run_records
            if len(out) >= count * record_size:
                break
        return bytes(out)

    def _extract_runlist(self, record: bytes, attr_type: int) -> bytes:
        rec = bytearray(record)
        fixup_off = struct.unpack_from('<H', rec, 4)[0]
        fixup_count = struct.unpack_from('<H', rec, 6)[0]
        for i in range(1, fixup_count):
            val = struct.unpack_from('<H', rec, fixup_off + i * 2)[0]
            fix_pos = 512 * i - 2
            if fix_pos + 2 <= len(rec):
                rec[fix_pos:fix_pos + 2] = struct.pack('<H', val)
        record = bytes(rec)
        pos = struct.unpack_from('<H', record, 20)[0]
        while pos + 8 <= len(record):
            attr_type_cur = struct.unpack_from('<I', record, pos)[0]
            if attr_type_cur == ATTR_STOP:
                break
            attr_len = struct.unpack_from('<I', record, pos + 4)[0]
            if attr_len == 0 or pos + attr_len > len(record):
                break
            if attr_type_cur == attr_type:
                non_resident = record[pos + 8]
                if non_resident:
                    run_off = struct.unpack_from('<H', record, pos + 32)[0]
                    return record[pos + run_off:pos + attr_len]
            pos += attr_len
        return b''

    def _parse_record_batch(self, data: bytes, start: int, count: int, record_size: int) -> None:
        for i in range(count):
            raw = data[i * record_size:(i + 1) * record_size]
            if len(raw) < 64 or raw[:4] != FILE_MAGIC:
                continue
            rec = self._parse_record(raw, start + i)
            if rec:
                self.records[rec.record_number] = rec

    def _parse_record(self, raw: bytes, number: int) -> Optional[MftRecord]:
        flags = struct.unpack_from('<H', raw, 22)[0]
        is_dir = bool(flags & 2)
        attr_pos = struct.unpack_from('<H', raw, 20)[0]
        name = ''
        parent = 0
        file_size = 0
        has_data = False
        name = ''
        parent = 0
        file_size = 0
        name_ns = 2
        has_data = False
        while attr_pos + 16 <= len(raw):
            attr_type = struct.unpack_from('<I', raw, attr_pos)[0]
            if attr_type == ATTR_STOP:
                break
            attr_len = struct.unpack_from('<I', raw, attr_pos + 4)[0]
            if attr_len < 16 or attr_pos + attr_len > len(raw):
                break
            if attr_type == ATTR_FILE_NAME:
                content_off = struct.unpack_from('<H', raw, attr_pos + 20)[0]
                fn_raw = raw[attr_pos + content_off:attr_pos + attr_len]
                if len(fn_outw) >= 66:
                    cand_len = fn_outw[64]
                    cand_ns = fn_outw[65]
                    cand_raw = fn_outw[66:66 + cand_len * 2]
                    try:
                        cand = cand_raw.decode('utf-16-le', errors='replace').rstrip('\x00')
                    except Exception:
                        cand = ''
                    if cand and (not name or name_ns == 2):
                        name = cand
                        name_ns = cand_ns
                        parent_ref = struct.unpack_from('<Q', fn_outw, 0)[0]
                        parent = parent_ref & 281474976710655
                        file_size = struct.unpack_from('<Q', fn_outw, 56)[0]
            if attr_type == ATTR_DATA:
                non_resident = raw[attr_pos + 8]
                if non_resident:
                    real_size = struct.unpack_from('<Q', raw, attr_pos + 56)[0]
                    if real_size:
                        file_size = real_size
                has_data = True
            attr_pos += attr_len
        if not name:
            return None
        in_use = not bool(flags & 1)
        return MftRecord(record_number=number, parent_number=parent, name=name, is_dir=is_dir, is_deleted=not in_use, file_size=file_size)

    def list_files(self, limit: int=100, include_deleted: bool=False) -> list[dict]:
        if not self.records:
            self._load_mft_data()
        out = []
        for num in sorted(self.records):
            rec = self.records[num]
            if rec.is_deleted and (not include_deleted):
                continue
            out.append(rec.to_dict())
            if len(out) >= limit:
                break
        return out

    def build_paths(self) -> dict[int, str]:
        if not self.records:
            self._load_mft_data()
        paths: dict[int, str] = {}
        cache: dict[int, str] = {}

        def resolve(num: int) -> str:
            if num in cache:
                return cache[num]
            rec = self.records.get(num)
            if rec is None:
                return '?'
            if num in (5,):
                cache[num] = '\\'
                return '\\'
            parent = rec.parent_number
            if parent == num or parent not in self.records:
                parent_path = '\\'
            else:
                parent_path = resolve(parent)
            p = f'{parent_path}{rec.name}\\' if rec.is_dir else f'{parent_path}{rec.name}'
            cache[num] = p
            return p
        for num in self.records:
            paths[num] = resolve(num)
        return paths

    def find_by_name(self, name: str, limit: int=20) -> list[MftRecord]:
        if not self.records:
            self._load_mft_data()
        want = name.lower()
        hits = []
        for rec in self.records.values():
            if rec.name.lower() == want or rec.name.lower().endswith('\\' + want):
                hits.append(rec)
                if len(hits) >= limit:
                    break
        return hits

    def extract_file(self, record_number: int, max_bytes: int=256 * 1024 * 1024) -> bytes:
        self._fh.seek(self.part.mft_offset + record_number * self.part.mft_record_size)
        raw = self._fh.read(self.part.mft_record_size)
        if raw[:4] != FILE_MAGIC:
            raise ValueError(f'Invalid record {record_number}')
        pos = struct.unpack_from('<H', raw, 20)[0]
        fixup_off = struct.unpack_from('<H', raw, 4)[0]
        fixup_count = struct.unpack_from('<H', raw, 6)[0]
        raw = bytearray(raw)
        for i in range(1, fixup_count):
            val = struct.unpack_from('<H', raw, fixup_off + i * 2)[0]
            fix_pos = 512 * i - 2
            raw[fix_pos:fix_pos + 2] = struct.pack('<H', val)
        raw = bytes(raw)
        out = bytearray()
        while pos + 16 <= len(raw):
            attr_type = struct.unpack_from('<I', raw, pos)[0]
            if attr_type == ATTR_STOP:
                break
            attr_len = struct.unpack_from('<I', raw, pos + 4)[0]
            if attr_len < 16 or pos + attr_len > len(raw):
                break
            if attr_type == ATTR_DATA and (not struct.unpack_from('<I', raw, pos + 8)[0] & 4294967295) and (raw[pos + 8] == 1):
                run_off = struct.unpack_from('<H', raw, pos + 32)[0]
                runs = self.parse_runlist(raw[pos + run_off:pos + attr_len])
                for lcn, length in runs:
                    if lcn is None:
                        out.extend(b'\x00' * (length * self.part.cluster_size))
                    else:
                        phys = self.part.boot_offset + lcn * self.part.cluster_size
                        chunk = self.read(phys, length * self.part.cluster_size)
                        out.extend(chunk)
                        if len(out) >= max_bytes:
                            break
            pos += attr_len
        return bytes(out[:max_bytes])

    def summary(self) -> dict:
        if not self.records:
            try:
                self._load_mft_data()
            except Exception as e:
                logger.warning(f'MFT load error: {e}')
        return {'image': str(self.path), 'partition': self.part.to_dict(), 'records': len(self.records), 'parsed': getattr(self, '_records_parsed', 0)}
__all__ = ['NtfsImage', 'MftRecord', 'PartitionInfo', 'find_partitions']
