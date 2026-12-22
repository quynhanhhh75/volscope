from __future__ import annotations
import struct
import time
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent))
from generate_win10_dump import WindowsMemoryGenerator, KUSD_OFFSETS, to_filetime
from generate_kernel_dump import DUMP_HEADER_SIGNATURE, VALID_DUMP_64, IMAGE_FILE_MACHINE_AMD64, build_kernel_dump_header, build_kd_debugger_data_block
DUMP_TYPE_KERNEL_MEMORY = 8
DUMP_TYPE_COMPLETE = 10
RDMP_MARKER = 64
RDMP_SIGNATURE = 1347241042
RDMP_VALID_DUMP = 1347245380

def build_rdmp_header(dump_type: int, total_pages: int, pages_present_count: int, bitmap_bytes: bytes, first_page_offset: int) -> bytes:
    buf = bytearray(4096)
    struct.pack_into('<I', buf, 0, RDMP_MARKER)
    struct.pack_into('<I', buf, 4, RDMP_SIGNATURE)
    struct.pack_into('<I', buf, 8, RDMP_VALID_DUMP)
    struct.pack_into('<I', buf, 12, 0)
    metadata_size = first_page_offset - 8224
    struct.pack_into('<Q', buf, 16, metadata_size)
    struct.pack_into('<Q', buf, 24, first_page_offset)
    if dump_type == DUMP_TYPE_COMPLETE:
        struct.pack_into('<Q', buf, 32, total_pages)
        struct.pack_into('<Q', buf, 40, 0)
    else:
        struct.pack_into('<Q', buf, 32, 305419896)
        struct.pack_into('<Q', buf, 40, 2271560481)
    bitmap_size = len(bitmap_bytes)
    buf[48:48 + bitmap_size] = bitmap_bytes
    return bytes(buf[:48 + bitmap_size])

def ror64(value: int, count: int) -> int:
    count &= 63
    if count == 0:
        return value & (1 << 64) - 1
    return value >> count | value << 64 - count & (1 << 64) - 1

def encode_pointer(decoded: int, ki_wait_never: int, ki_wait_always: int) -> int:
    """Win8+ KDBG list pointer obfuscation (inverse of decode_pointer)."""
    count = ki_wait_never & 255
    return (ror64((decoded ^ ki_wait_always) & (1 << 64) - 1, -count) ^ ki_wait_never) & (1 << 64) - 1

def build_encoded_kd_debugger_data_block(ps_active_process_head_phys: int, ps_loaded_module_list_phys: int, ki_wait_never: int, ki_wait_always: int) -> bytes:
    """KDDEBUGGER_DATA64 with Win8+ KiWaitNever/Always pointer encoding."""
    buf = bytearray(512)
    buf[:4] = b'KDBG'
    struct.pack_into('<Q', buf, 8, 200)
    struct.pack_into('<Q', buf, 0x10, encode_pointer(18446735277616529408 + ps_active_process_head_phys, ki_wait_never, ki_wait_always))
    struct.pack_into('<Q', buf, 0x18, encode_pointer(18446735277616529408 + ps_loaded_module_list_phys, ki_wait_never, ki_wait_always))
    struct.pack_into('<Q', buf, 0x100, ki_wait_never)
    struct.pack_into('<Q', buf, 0x108, ki_wait_always)
    struct.pack_into('<Q', buf, 0x48, encode_pointer(18446735277616529408 + ps_loaded_module_list_phys, ki_wait_never, ki_wait_always))
    return bytes(buf)

def generate_rdmp_kernel_dump(output_path: str) -> None:
    print(f'[*] Building RDMP KernelMemoryDump (type 8)...')
    gen = WindowsMemoryGenerator()
    physical_data = gen.build()
    kdblock_phys = 50331648
    ps_loaded_module_list_phys = 67108864
    ps_active_process_head_phys = 16777216
    ki_wait_never = 19088743
    ki_wait_always = 2305843009213693951
    kdblock_data = build_encoded_kd_debugger_data_block(ps_active_process_head_phys, ps_loaded_module_list_phys, ki_wait_never, ki_wait_always)
    physical_data_ba = bytearray(physical_data)
    physical_data_ba[kdblock_phys:kdblock_phys + len(kdblock_data)] = kdblock_data
    # PsActiveProcessHead is a separate LIST_ENTRY: Flink/Blink -> System
    # EPROCESS ActiveProcessLinks (System EPROCESS @ pool 0x1000000, links +0x448)
    links_off = 1096
    first_eproc_phys = 16777216
    head_entry_phys = 16781312
    struct.pack_into('<Q', physical_data_ba, head_entry_phys, 18446735277616529408 + first_eproc_phys + links_off)
    struct.pack_into('<Q', physical_data_ba, head_entry_phys + 8, 18446735277616529408 + first_eproc_phys + links_off)
    # make the encoded PsActiveProcessHead point at the head entry VA
    physical_data_ba[kdblock_phys:kdblock_phys + len(kdblock_data)] = build_encoded_kd_debugger_data_block(head_entry_phys, ps_loaded_module_list_phys, ki_wait_never, ki_wait_always)
    ldr_data_table_phys = 67112960
    ldr_entries = build_ldr_data_table_entries()
    for i, entry_data in enumerate(ldr_entries):
        offset = ldr_data_table_phys + i * 4096
        if offset + len(entry_data) > len(physical_data_ba):
            break
        physical_data_ba[offset:offset + len(entry_data)] = entry_data
    head_flink = ldr_data_table_phys
    head_blink = ldr_data_table_phys + (len(ldr_entries) - 1) * 4096
    struct.pack_into('<Q', physical_data_ba, ps_loaded_module_list_phys, head_flink)
    struct.pack_into('<Q', physical_data_ba, ps_loaded_module_list_phys + 8, head_blink)
    physical_data = bytes(physical_data_ba)
    pages_present_indices: list[int] = [0, 1, 2, 3, 4, 64, 4096, 4097, 4098, 4099, 4100, 4101, 4102, 4103, 4104, 4105, 4106, 4107, 4108, 4109, 4110, 4111, 4112, 4113, 8192, 12288, 12289, 16384, 16385, 16386, 16387, 16388, 16389, 28672]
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
    rdmp_first_page = 8192 + 48 + bitmap_size
    rdmp_header_data = build_rdmp_header(dump_type=DUMP_TYPE_KERNEL_MEMORY, total_pages=total_pages, pages_present_count=pages_present_count, bitmap_bytes=bytes(bitmap), first_page_offset=rdmp_first_page)
    header = build_kernel_dump_header(DUMP_TYPE_KERNEL_MEMORY, total_pages, kdblock_phys)
    full_header_size = 8192 + len(rdmp_header_data)
    full_header = bytearray(full_header_size)
    full_header[:8192] = header
    full_header[8192:8192 + len(rdmp_header_data)] = rdmp_header_data
    pages_data = b''
    for page_idx in pages_present_indices:
        page_offset = page_idx * 4096
        page_content = physical_data[page_offset:page_offset + 4096]
        pages_data += page_content
    final = bytes(full_header) + pages_data
    Path(output_path).write_bytes(final)
    print(f'\n[*] Wrote RDMP KernelMemoryDump {len(final)} bytes to {output_path}')
    print(f'    Header: {len(full_header)} bytes (8KB DUMP_HEADER64 + {len(rdmp_header_data)} bytes RDMP)')
    print(f'    Pages: {pages_present_count} * 4KB = {len(pages_data)} bytes')
    print(f"    MD5: {__import__('hashlib').md5(final).hexdigest()}")

def generate_rdmp_complete_dump(output_path: str) -> None:
    print(f'[*] Building RDMP CompleteMemoryDump (type 10)...')
    gen = WindowsMemoryGenerator()
    physical_data = gen.build()
    kdblock_phys = 50331648
    ps_loaded_module_list_phys = 67108864
    kdblock_data = build_kd_debugger_data_block(ps_loaded_module_list_phys=ps_loaded_module_list_phys)
    physical_data_ba = bytearray(physical_data)
    physical_data_ba[kdblock_phys:kdblock_phys + len(kdblock_data)] = kdblock_data
    ldr_data_table_phys = 67112960
    ldr_entries = build_ldr_data_table_entries()
    for i, entry_data in enumerate(ldr_entries):
        offset = ldr_data_table_phys + i * 4096
        if offset + len(entry_data) > len(physical_data_ba):
            break
        physical_data_ba[offset:offset + len(entry_data)] = entry_data
    head_flink = ldr_data_table_phys
    head_blink = ldr_data_table_phys + (len(ldr_entries) - 1) * 4096
    struct.pack_into('<Q', physical_data_ba, ps_loaded_module_list_phys, head_flink)
    struct.pack_into('<Q', physical_data_ba, ps_loaded_module_list_phys + 8, head_blink)
    physical_data = bytes(physical_data_ba)
    pages_present_indices: list[int] = list(range(0, 256))
    pages_present_indices.extend(range(4096, 4128))
    pages_present_indices.append(12288)
    pages_present_indices.append(16384)
    pages_present_indices.extend(range(16385, 16390))
    pages_present_indices.append(28672)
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
    rdmp_first_page = 8192 + 48 + bitmap_size
    rdmp_header_data = build_rdmp_header(dump_type=DUMP_TYPE_COMPLETE, total_pages=total_pages, pages_present_count=pages_present_count, bitmap_bytes=bytes(bitmap), first_page_offset=rdmp_first_page)
    header = build_kernel_dump_header(DUMP_TYPE_COMPLETE, total_pages, kdblock_phys)
    full_header_size = 8192 + len(rdmp_header_data)
    full_header = bytearray(full_header_size)
    full_header[:8192] = header
    full_header[8192:8192 + len(rdmp_header_data)] = rdmp_header_data
    pages_data = b''
    for page_idx in pages_present_indices:
        page_offset = page_idx * 4096
        page_content = physical_data[page_offset:page_offset + 4096]
        pages_data += page_content
    final = bytes(full_header) + pages_data
    Path(output_path).write_bytes(final)
    print(f'\n[*] Wrote RDMP CompleteMemoryDump {len(final)} bytes to {output_path}')
    print(f'    Pages: {pages_present_count} * 4KB = {len(pages_data)} bytes')
    print(f"    MD5: {__import__('hashlib').md5(final).hexdigest()}")

def build_ldr_data_table_entries() -> list[bytes]:
    modules = [('ntoskrnl.exe', 'C:\\Windows\\System32\\ntoskrnl.exe', 18446735277616529408, 1048576), ('hal.dll', 'C:\\Windows\\System32\\hal.dll', 18446735277629112320, 393216), ('ntfs.sys', 'C:\\Windows\\System32\\drivers\\ntfs.sys', 18446735277629636608, 2097152), ('win32k.sys', 'C:\\Windows\\System32\\win32k.sys', 18446735277635928064, 4194304), ('tcpip.sys', 'C:\\Windows\\System32\\drivers\\tcpip.sys', 18446735277642219520, 3145728)]
    n_mods = len(modules)
    head_phys = 67108864
    base_phys = 67112960
    entry_phys_list: list[int] = []
    for i in range(n_mods):
        entry_phys_list.append(base_phys + i * 4096)
    entries: list[bytes] = []
    for i, (name, full_path, dll_base, size_image) in enumerate(modules):
        entry_phys = entry_phys_list[i]
        if i == n_mods - 1:
            next_entry_phys = head_phys
        else:
            next_entry_phys = entry_phys_list[(i + 1) % n_mods]
        if i == 0:
            prev_entry_phys = head_phys
        else:
            prev_entry_phys = entry_phys_list[(i - 1) % n_mods]
        buf = bytearray(4096)
        struct.pack_into('<Q', buf, 0, next_entry_phys)
        struct.pack_into('<Q', buf, 8, prev_entry_phys)
        struct.pack_into('<Q', buf, 16, next_entry_phys + 16 if next_entry_phys != head_phys else head_phys + 16)
        struct.pack_into('<Q', buf, 24, prev_entry_phys + 16 if prev_entry_phys != head_phys else head_phys + 16)
        struct.pack_into('<Q', buf, 48, dll_base)
        struct.pack_into('<Q', buf, 56, dll_base + 4096)
        struct.pack_into('<I', buf, 64, size_image)
        full_len_bytes = len(full_path) * 2
        full_str_buf_phys = entry_phys + 256
        full_str_bytes = full_path.encode('utf-16-le') + b'\x00\x00'
        buf[256:256 + len(full_str_bytes)] = full_str_bytes
        struct.pack_into('<H', buf, 72, full_len_bytes)
        struct.pack_into('<H', buf, 74, full_len_bytes + 2)
        struct.pack_into('<I', buf, 76, 0)
        struct.pack_into('<Q', buf, 80, full_str_buf_phys)
        base_len_bytes = len(name) * 2
        base_str_buf_phys = entry_phys + 768
        base_str_bytes = name.encode('utf-16-le') + b'\x00\x00'
        buf[768:768 + len(base_str_bytes)] = base_str_bytes
        struct.pack_into('<H', buf, 88, base_len_bytes)
        struct.pack_into('<H', buf, 90, base_len_bytes + 2)
        struct.pack_into('<I', buf, 92, 0)
        struct.pack_into('<Q', buf, 96, base_str_buf_phys)
        entries.append(bytes(buf))
    return entries
if __name__ == '__main__':
    out_kernel_rdmp = sys.argv[1] if len(sys.argv) > 1 else 'samples/win10_19041_rdmp_kernel.dmp'
    out_complete_rdmp = sys.argv[2] if len(sys.argv) > 2 else 'samples/win10_19041_rdmp_complete.dmp'
    Path(out_kernel_rdmp).parent.mkdir(parents=True, exist_ok=True)
    generate_rdmp_kernel_dump(out_kernel_rdmp)
    print()
    generate_rdmp_complete_dump(out_complete_rdmp)
