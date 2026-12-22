from __future__ import annotations
import struct
import time
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent))
from generate_win10_dump import WindowsMemoryGenerator, KUSD_OFFSETS, to_filetime
DUMP_HEADER_SIGNATURE = 1162297680
VALID_DUMP_64 = 875976004
IMAGE_FILE_MACHINE_AMD64 = 34404
DUMP_TYPE_FULL = 1
DUMP_TYPE_BMP = 5
BMP_SIGNATURE_SDMP = 1347241043
BMP_VALID_DUMP = 1347245380
KUSD_PHYS_OFFSET = 262144

def w32(buf, off, v):
    struct.pack_into('<I', buf, off, v & 4294967295)

def w64(buf, off, v):
    struct.pack_into('<Q', buf, off, v & 18446744073709551615)

def build_kernel_dump_header(dump_type: int, total_pages: int, kd_debugger_data_block_phys: int) -> bytearray:
    header = bytearray(8192)
    w32(header, 0, DUMP_HEADER_SIGNATURE)
    w32(header, 4, VALID_DUMP_64)
    w32(header, 8, 15)
    w32(header, 12, 0)
    w64(header, 16, 4096)
    w64(header, 24, 18446736377128157184)
    w64(header, 32, 18446735277616529408 + 65536)
    w64(header, 40, 18446735277616529408 + 131072)
    w32(header, 48, IMAGE_FILE_MACHINE_AMD64)
    w32(header, 52, 1)
    w32(header, 56, 123)
    w64(header, 64, 18446735277616529408)
    w64(header, 72, 0)
    w64(header, 80, 0)
    w64(header, 88, 0)
    version_user = b'Win10_19041_x64 VolScope Synthetic\x00'
    header[96:96 + 32] = version_user[:32].ljust(32, b'\x00')
    w64(header, 128, kd_debugger_data_block_phys)
    w32(header, 136, 1)
    w32(header, 140, 0)
    w64(header, 144, total_pages)
    w64(header, 152, 0)
    w64(header, 160, total_pages)
    CTX_BASE = 840
    w32(header, CTX_BASE + 48, 1048607)
    w32(header, CTX_BASE + 52, 8064)
    struct.pack_into('<H', header, CTX_BASE + 56, 16)
    struct.pack_into('<H', header, CTX_BASE + 58, 43)
    struct.pack_into('<H', header, CTX_BASE + 60, 43)
    struct.pack_into('<H', header, CTX_BASE + 62, 83)
    struct.pack_into('<H', header, CTX_BASE + 64, 43)
    struct.pack_into('<H', header, CTX_BASE + 66, 24)
    w32(header, CTX_BASE + 68, 262658)
    w64(header, CTX_BASE + 120, 1099511627775)
    w64(header, CTX_BASE + 128, 3735928559)
    w64(header, CTX_BASE + 136, 3405691582)
    w64(header, CTX_BASE + 144, 4096)
    w64(header, CTX_BASE + 152, 18446735277616529408 + 16)
    w64(header, CTX_BASE + 160, 18446735277616529408 + 32)
    w64(header, CTX_BASE + 184, 4660)
    w64(header, CTX_BASE + 192, 22136)
    w64(header, CTX_BASE + 248, 18446735277616529408 + 256)
    w32(header, 3840, 3221225622)
    w32(header, 3844, 0)
    w64(header, 3848, 0)
    w64(header, 3856, 18446735277616529408 + 256)
    w32(header, 3864, 2)
    w64(header, 3872, 0)
    w64(header, 3880, 18446744073709551615)
    w32(header, 3992, dump_type)
    w64(header, 4000, total_pages * 4096)
    w64(header, 4008, to_filetime(time.time()))
    comment = b'VolScope synthetic Windows kernel dump - DO NOT RUN ON REAL WINDOWS\x00'
    header[4016:4016 + 128] = comment[:128].ljust(128, b'\x00')
    w64(header, 4144, 3600 * 10000000)
    w32(header, 4152, 0)
    w32(header, 4156, 0)
    w32(header, 4160, 1)
    w32(header, 4164, 272)
    w32(header, 4168, 0)
    header[4173] = 1
    w32(header, 4176, 0)
    w32(header, 4180, 1)
    return header

def build_bmp_header(pages_present: int, total_pages: int, first_page_offset: int, bitmap_bytes: bytes) -> bytes:
    buf = bytearray(8192)
    w32(buf, 0, BMP_SIGNATURE_SDMP)
    w32(buf, 4, BMP_VALID_DUMP)
    w64(buf, 32, first_page_offset)
    w64(buf, 40, pages_present)
    w64(buf, 48, total_pages)
    bitmap_size = len(bitmap_bytes)
    buf[56:56 + bitmap_size] = bitmap_bytes
    return bytes(buf[:56 + bitmap_size])

def build_kd_debugger_data_block(ps_loaded_module_list_phys: int=18446735277616594944) -> bytes:
    buf = bytearray(256)
    w64(buf, 0, 18446735277616529408)
    w64(buf, 8, ps_loaded_module_list_phys)
    w64(buf, 16, 18446735277616529408 + 131072)
    w32(buf, 24, 200)
    w32(buf, 28, 27)
    w64(buf, 32, 18446735277616529408 + 262144)
    w64(buf, 48, 18446735277616529408 + 327680)
    w64(buf, 140, 18446736377128157184)
    w32(buf, 224, 2368)
    w32(buf, 228, 2056)
    w32(buf, 232, 1536)
    w32(buf, 236, 4096)
    w32(buf, 240, 4096)
    w64(buf, 248, ps_loaded_module_list_phys)
    return bytes(buf)

def generate_full_kernel_dump(output_path: str) -> None:
    print(f'[*] Building FullDump (linear layout)...')
    gen = WindowsMemoryGenerator()
    physical_data = gen.build()
    kdblock_phys = 33554432
    kdblock_data = build_kd_debugger_data_block()
    physical_data_ba = bytearray(physical_data)
    physical_data_ba[kdblock_phys:kdblock_phys + len(kdblock_data)] = kdblock_data
    physical_data = bytes(physical_data_ba)
    print(f'    [+] KDDEBUGGER_DATA64 placed at physical {kdblock_phys:#x}')
    total_pages = len(physical_data) // 4096
    header = build_kernel_dump_header(DUMP_TYPE_FULL, total_pages, kdblock_phys)
    final = bytes(header) + physical_data
    Path(output_path).write_bytes(final)
    print(f'\n[*] Wrote FullDump {len(final)} bytes to {output_path}')
    print(f'    Header: {len(header)} bytes')
    print(f'    Physical: {len(physical_data)} bytes ({total_pages} pages)')
    print(f"    MD5: {__import__('hashlib').md5(final).hexdigest()}")

def generate_bmp_kernel_dump(output_path: str) -> None:
    print(f'[*] Building BMPDump (bitmap-based)...')
    gen = WindowsMemoryGenerator()
    physical_data = gen.build()
    kdblock_phys = 33554432
    kdblock_data = build_kd_debugger_data_block()
    physical_data_ba = bytearray(physical_data)
    physical_data_ba[kdblock_phys:kdblock_phys + len(kdblock_data)] = kdblock_data
    physical_data = bytes(physical_data_ba)
    pages_present_indices: list[int] = [0, 1, 2, 3, 4, 64]
    for i in range(28):
        pages_present_indices.append(4096 + i)
    kdblock_phys_new = 50331648
    physical_data_ba[33554432:33554432 + len(kdblock_data)] = b'\x00' * len(kdblock_data)
    physical_data_ba[kdblock_phys_new:kdblock_phys_new + len(kdblock_data)] = kdblock_data
    physical_data = bytes(physical_data_ba)
    pages_present_indices.extend([12288])
    pages_present_indices.append(28672)
    pages_present_indices.append(24576)
    pages_present_indices = sorted(set(pages_present_indices))
    pages_present_count = len(pages_present_indices)
    total_pages = len(physical_data) // 4096
    print(f'    [+] {pages_present_count} pages present (out of {total_pages} total)')
    bitmap_size = (total_pages + 7) // 8
    bitmap = bytearray(bitmap_size)
    for page_idx in pages_present_indices:
        byte_idx = page_idx // 8
        bit_idx = page_idx % 8
        bitmap[byte_idx] |= 1 << bit_idx
    bmp_first_page = 8192 + 56 + bitmap_size
    bmp_header_data = build_bmp_header(pages_present=pages_present_count, total_pages=total_pages, first_page_offset=bmp_first_page, bitmap_bytes=bytes(bitmap))
    header = build_kernel_dump_header(DUMP_TYPE_BMP, total_pages, kdblock_phys_new)
    full_header_size = 8192 + len(bmp_header_data)
    full_header = bytearray(full_header_size)
    full_header[:8192] = header
    full_header[8192:8192 + len(bmp_header_data)] = bmp_header_data
    pages_data = b''
    for page_idx in pages_present_indices:
        page_offset = page_idx * 4096
        page_content = physical_data[page_offset:page_offset + 4096]
        pages_data += page_content
    final = bytes(full_header) + pages_data
    Path(output_path).write_bytes(final)
    print(f'\n[*] Wrote BMPDump {len(final)} bytes to {output_path}')
    print(f'    Header: {len(full_header)} bytes')
    print(f'    BMP header + bitmap: {len(bmp_header_data)} bytes')
    print(f'    Pages: {pages_present_count} * 4KB = {len(pages_data)} bytes')
    print(f"    MD5: {__import__('hashlib').md5(final).hexdigest()}")
if __name__ == '__main__':
    import sys
    out_full = sys.argv[1] if len(sys.argv) > 1 else 'samples/win10_19041_kernel.dmp'
    out_bmp = sys.argv[2] if len(sys.argv) > 2 else 'samples/win10_19041_bmp.dmp'
    Path(out_full).parent.mkdir(parents=True, exist_ok=True)
    generate_full_kernel_dump(out_full)
    print()
    generate_bmp_kernel_dump(out_bmp)
