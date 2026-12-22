from __future__ import annotations
import logging
import struct
from dataclasses import dataclass, field
from typing import Iterator, Optional
logger = logging.getLogger('volscope.network.pcap')
PCAP_MAGIC_LE = 2712847316
PCAP_MAGIC_BE = 3569595041
PCAPNG_MAGIC = 168627466
LINKTYPE_ETHERNET = 1
LINKTYPE_NULL = 0
LINKTYPE_LINUX_SLL = 113

@dataclass
class Packet:
    index: int
    ts_sec: int
    ts_usec: int
    captured_len: int
    original_len: int
    link_type: int
    data: bytes
    offset: int

    def to_dict(self) -> dict:
        return {'index': self.index, 'ts': f'{self.ts_sec}.{self.ts_usec:06d}', 'captured_len': self.captured_len, 'link_type': self.link_type}

@dataclass
class EthHeader:
    dst_mac: str
    src_mac: str
    ethertype: int

@dataclass
class IPHeader:
    version: int
    ihl: int
    total_len: int
    proto: int
    src: str
    dst: str
    ttl: int
    forg_offset: int
    header_len: int
    src_bytes: bytes
    dst_bytes: bytes

@dataclass
class TCPHeader:
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    header_len: int
    payload_len: int

@dataclass
class UDPHeader:
    sport: int
    dport: int
    length: int
    payload_len: int

class PurePcapParser:

    def __init__(self, path: str, max_packets: int=0):
        self.path = path
        self.max_packets = max_packets
        self.link_type = LINKTYPE_ETHERNET
        self.snaplen = 0
        self.big_endian = False
        self.is_ng = False
        self.size = 0

    def open_info(self) -> dict:
        with open(self.path, 'rb') as fh:
            head = fh.read(40)
        self.size = __import__('os').path.getsize(self.path)
        magic = struct.unpack('<I', head[:4])[0]
        info: dict = {'path': self.path, 'size': self.size, 'format': 'pcapng' if magic == PCAPNG_MAGIC else 'pcap'}
        if magic == PCAPNG_MAGIC:
            self.is_ng = True
            self.link_type = LINKTYPE_ETHERNET
        elif magic in (PCAP_MAGIC_LE, PCAP_MAGIC_BE):
            self.big_endian = magic == PCAP_MAGIC_BE
            fmt = '>' if self.big_endian else '<'
            self.link_type = struct.unpack(f'{fmt}I', head[20:24])[0]
            self.snaplen = struct.unpack(f'{fmt}I', head[16:20])[0]
            info['link_type'] = self.link_type
            info['snaplen'] = self.snaplen
        else:
            raise ValueError(f'Not a file PCAP/PCAPNG: magic={magic:#x}')
        return info

    def iter_packets(self) -> Iterator[Packet]:
        self.open_info()
        index = 0
        with open(self.path, 'rb') as fh:
            if self.is_ng:
                yield from self._iter_pcapng(fh)
                return
            fmt = '>' if self.big_endian else '<'
            header_size = 16
            pos = 24
            fh.seek(pos)
            while True:
                hdr = fh.read(header_size)
                if len(hdr) < header_size:
                    break
                ts_sec, ts_usec, cap_len, orig_len = struct.unpack(f'{fmt}IIII', hdr)
                if cap_len > 262144 or cap_len == 0:
                    logger.warning(f'Bad packet header at {pos:#x} (cap_len={cap_len}) - stopping')
                    break
                data = fh.read(cap_len)
                if len(data) < cap_len:
                    break
                yield Packet(index=index, ts_sec=ts_sec, ts_usec=ts_usec, captured_len=cap_len, original_len=orig_len, link_type=self.link_type, data=data, offset=pos)
                pos += header_size + cap_len
                index += 1
                if self.max_packets and index >= self.max_packets:
                    break

    def _iter_pcapng(self, fh) -> Iterator[Packet]:
        fmt = '<'
        index = 0
        current_link = LINKTYPE_ETHERNET
        while True:
            block_hdr = fh.read(8)
            if len(block_hdr) < 8:
                break
            block_type, block_len = struct.unpack(f'{fmt}II', block_hdr)
            if block_len < 12 or block_len > 1 << 24:
                break
            body = fh.read(max(0, block_len - 12))
            fh.read(4)
            if block_type == 1:
                if len(body) >= 8:
                    major, minor = struct.unpack_from('<HH', body, 8)
            elif block_type == 6:
                iface, ts_high, ts_low, cap_len, orig_len = struct.unpack_from('<IIIII', body)
                data = body[20:20 + cap_len]
                ts_us = ts_high << 32 | ts_low
                yield Packet(index=index, ts_sec=ts_us // 1000000, ts_usec=ts_us % 1000000, captured_len=cap_len, original_len=orig_len, link_type=current_link, data=data, offset=0)
                index += 1
            elif block_type == 0:
                break
            elif block_type == 5:
                pass

    def decode_eth(self, data: bytes) -> Optional[EthHeader]:
        if len(data) < 14:
            return None
        dst = data[:6].hex(':')
        src = data[6:12].hex(':')
        et = struct.unpack('>H', data[12:14])[0]
        return EthHeader(dst_mac=dst, src_mac=src, ethertype=et)

    def decode_ip(self, data: bytes) -> Optional[IPHeader]:
        if len(data) < 20:
            return None
        v_ihl = data[0]
        version = v_ihl >> 4
        ihl = (v_ihl & 15) * 4
        if version == 4 and ihl >= 20 and (len(data) >= ihl):
            total_len = struct.unpack('>H', data[2:4])[0]
            ttl = data[8]
            proto = data[9]
            foutg = struct.unpack('>H', data[6:8])[0] & 8191
            src = '.'.join((str(b) for b in data[12:16]))
            dst = '.'.join((str(b) for b in data[16:20]))
            return IPHeader(version=4, ihl=ihl, total_len=total_len, proto=proto, src=src, dst=dst, ttl=ttl, forg_offset=foutg, header_len=ihl, src_bytes=data[12:16], dst_bytes=data[16:20])
        if version == 6 and len(data) >= 40:
            src = self._fmt_ipv6(data[8:24])
            dst = self._fmt_ipv6(data[24:40])
            proto = data[6]
            return IPHeader(version=6, ihl=40, total_len=struct.unpack('>H', data[4:6])[0], proto=proto, src=src, dst=dst, ttl=data[7], forg_offset=0, header_len=40, src_bytes=data[8:24], dst_bytes=data[24:40])
        return None

    @staticmethod
    def _fmt_ipv6(raw: bytes) -> str:
        groups = [f"{struct.unpack_from('>H', raw, i)[0]:x}" for i in range(0, 16, 2)]
        return ':'.join(groups)

    def decode_tcp(self, data: bytes) -> Optional[TCPHeader]:
        if len(data) < 20:
            return None
        sport, dport, seq, ack = struct.unpack_from('>HHII', data)
        off_flags = struct.unpack_from('>H', data, 12)[0]
        header_len = (off_flags >> 12) * 4
        flags = off_flags & 511
        if header_len < 20 or header_len > len(data):
            return None
        return TCPHeader(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, header_len=header_len, payload_len=len(data) - header_len)

    def decode_udp(self, data: bytes) -> Optional[UDPHeader]:
        if len(data) < 8:
            return None
        sport, dport, length, _chk = struct.unpack_from('>HHHH', data)
        return UDPHeader(sport=sport, dport=dport, length=length, payload_len=max(0, len(data) - 8))

    def decode_packet_layers(self, pkt: Packet) -> dict:
        out: dict = {'index': pkt.index, 'ts': pkt.ts_sec + pkt.ts_usec / 1000000.0}
        data = pkt.data
        if pkt.link_type == LINKTYPE_NULL:
            data = data[4:]
        elif pkt.link_type == LINKTYPE_LINUX_SLL:
            data = data[16:]
        elif pkt.link_type != LINKTYPE_ETHERNET:
            pass
        eth = self.decode_eth(data)
        if eth is None:
            return out
        out['eth'] = {'src': eth.src_mac, 'dst': eth.dst_mac, 'ethertype': hex(eth.ethertype)}
        payload = data[14:]
        if eth.ethertype == 33024 and len(data) >= 18:
            payload = data[18:]
        ip = self.decode_ip(payload)
        if ip is None:
            return out
        out['ip'] = {'src': ip.src, 'dst': ip.dst, 'proto': ip.proto}
        l4 = payload[ip.header_len:]
        if ip.proto == 6:
            tcp = self.decode_tcp(l4)
            if tcp:
                out['tcp'] = {'sport': tcp.sport, 'dport': tcp.dport, 'seq': tcp.seq, 'flags': hex(tcp.flags), 'payload_len': tcp.payload_len}
                out['payload'] = l4[tcp.header_len:]
        elif ip.proto == 17:
            udp = self.decode_udp(l4)
            if udp:
                out['udp'] = {'sport': udp.sport, 'dport': udp.dport, 'payload_len': udp.payload_len}
                out['payload'] = l4[8:]
        elif ip.proto == 1:
            out['icmp'] = {'type': l4[0] if l4 else 0, 'code': l4[1] if len(l4) > 1 else 0}
            out['payload'] = l4[4:]
        return out
__all__ = ['PurePcapParser', 'Packet', 'EthHeader', 'IPHeader', 'TCPHeader', 'UDPHeader']
