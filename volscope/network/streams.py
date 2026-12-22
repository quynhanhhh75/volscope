from __future__ import annotations
import base64
import logging
import re
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional
from volscope.network.pcap_parser import PurePcapParser
logger = logging.getLogger('volscope.network.streams')
TCP_FIN = 1
TCP_SYN = 2
TCP_RST = 4
TCP_PSH = 8
TCP_ACK = 16
HTTP_MAGIC_PATTERNS = ((b'GIF8', 'gif'), (b'\x89PNG', 'png'), (b'\xff\xd8\xff', 'jpg'), (b'PK\x03\x04', 'zip'), (b'%PDF', 'pdf'), (b'MZ', 'exe'), (b'\x1f\x8b', 'gz'), (b'\x7fELF', 'elf'))
UA_SUSPICIOUS = ('sqlmap', 'nikto', 'nmap scripting', 'masscan', 'zgrab', 'python-requests', 'dirbuster', 'gobuster', 'wpscan')
CMD_SUSPICIOUS = ('powershell -enc', 'powershell -w hidden', 'iex(', 'invoke-expression', 'downloadstring', 'certutil -urlcache', 'bitsadmin /transfer', 'whoami', 'net user /add', 'wmic /node:')

@dataclass
class FlowKey:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    proto: str

    def reversed(self) -> 'FlowKey':
        return FlowKey(self.dst_ip, self.dst_port, self.src_ip, self.src_port, self.proto)

    def as_pair(self) -> tuple:
        a = (self.src_ip, self.src_port)
        b = (self.dst_ip, self.dst_port)
        return (a, b) if a <= b else (b, a)

    def label(self) -> str:
        return f'{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} [{self.proto}]'

@dataclass
class TcpStream:
    key: FlowKey
    segments: list = field(default_factory=list)
    client_bytes: int = 0
    server_bytes: int = 0
    packets: int = 0
    start_ts: float = 0.0
    end_ts: float = 0.0

    def reassemble_client(self, max_bytes: int=32 * 1024 * 1024) -> bytes:
        return self._reassemble(max_bytes)

    def _reassemble(self, max_bytes: int) -> bytes:
        if not self.segments:
            return b''
        self.segments.sort(key=lambda s: (s[0], s[1]))
        out = bytearray()
        expected_seq = self.segments[0][0]
        for seq, data in self.segments:
            if not data:
                continue
            if seq < expected_seq:
                overlap = expected_seq - seq
                if overlap >= len(data):
                    continue
                data = data[overlap:]
                seq = expected_seq
            if seq > expected_seq and out:
                continue
            if len(out) + len(data) > max_bytes:
                break
            out.extend(data)
            expected_seq = seq + len(data)
        return bytes(out)

class StreamReassembler:

    def __init__(self):
        self._flows: dict[tuple, TcpStream] = {}

    def build(self, parser: PurePcapParser, max_packets: int=0) -> dict[tuple, TcpStream]:
        for pkt in parser.iter_packets():
            layers = parser.decode_packet_layers(pkt)
            tcp = layers.get('tcp')
            if not tcp or 'payload' not in layers:
                continue
            ip = layers['ip']
            key = FlowKey(src_ip=ip['src'], src_port=tcp['sport'], dst_ip=ip['dst'], dst_port=tcp['dport'], proto='tcp')
            canonical = self._canonical(key)
            flow = self._flows.get(canonical)
            if flow is None:
                flow = TcpStream(key=key)
                self._flows[canonical] = flow
                flow.start_ts = layers['ts']
            flow.end_ts = layers['ts']
            flow.packets += 1
            from_client = canonical[0] == (key.src_ip, key.src_port)
            if tcp['payload_len'] > 0:
                flow.segments.append((tcp['seq'], layers['payload']))
                if from_client:
                    flow.client_bytes += tcp['payload_len']
                else:
                    flow.server_bytes += tcp['payload_len']
        return self._flows

    def _canonical(self, key: FlowKey) -> tuple:
        a = (key.src_ip, key.src_port)
        b = (key.dst_ip, key.dst_port)
        if a <= b:
            return (a, b)
        return (b, a)

    def stats(self) -> dict:
        return {'flows': len(self._flows), 'total_packets': sum((f.packets for f in self._flows.values()))}

@dataclass
class HttpTransaction:
    method: str
    uri: str
    host: str
    user_agent: str
    status: int
    content_type: str
    body: bytes
    flow_label: str

def parse_http_stream(data: bytes) -> list[HttpTransaction]:
    txs: list[HttpTransaction] = []
    pos = 0
    max_tx = 64
    while pos < len(data) and len(txs) < max_tx:
        chunk = data[pos:pos + 65536]
        header_end = chunk.find(b'\r\n\r\n')
        if header_end < 0:
            break
        header_bytes = chunk[:header_end]
        try:
            text = header_bytes.decode('iso-8859-1', errors='replace')
        except Exception:
            break
        lines = text.split('\r\n')
        request_match = re.match('^([A-Z]{3,8}) (\\S+) HTTP/\\d\\.\\d$', lines[0])
        response_match = re.match('^HTTP/\\d\\.\\d (\\d{3})', lines[0])
        tx = HttpTransaction(method='', uri='', host='', user_agent='', status=0, content_type='', body=b'', flow_label='')
        body_len = 0
        for line in lines[1:]:
            low = line.lower()
            if low.startswith('host:'):
                tx.host = line[5:].strip()
            elif low.startswith('user-agent:'):
                tx.user_agent = line[11:].strip()
            elif low.startswith('content-type:'):
                tx.content_type = line[13:].strip()
            elif low.startswith('content-length:'):
                try:
                    body_len = int(line[15:].strip())
                except ValueError:
                    body_len = 0
        if request_match:
            tx.method, tx.uri = (request_match.group(1), request_match.group(2))
        elif response_match:
            tx.status = int(response_match.group(1))
        else:
            pos += header_end + 4
            continue
        body_start = pos + header_end + 4
        if tx.method in ('POST', 'PUT') or tx.status:
            body = data[body_start:body_start + min(body_len if body_len else 0, 4 * 1024 * 1024)]
            tx.body = body
            if body_len and len(body) < body_len:
                pos = body_start + body_len
            else:
                pos = body_start + len(body)
        else:
            pos = body_start
        txs.append(tx)
    return txs

class HttpCarver:

    def __init__(self):
        self.transactions: list[HttpTransaction] = []
        self.alerts: list[dict] = []

    def process(self, flows: dict[tuple, TcpStream]) -> dict:
        for canonical, flow in flows.items():
            data = flow.reassemble_client()
            if not data:
                continue
            if data[:4] in (b'HTTP', b'GET ', b'POST', b'PUT ') or b'\r\nHost:' in data[:2048]:
                txs = parse_http_stream(data)
                for tx in txs:
                    tx.flow_label = flow.key.label()
                    self.transactions.append(tx)
                self._detect_suspicious(data, flow)
            carved = self._carve_from_payload(data)
            for name, blob in carved:
                self.alerts.append({'type': 'carved_file', 'flow': flow.key.label(), 'name': name, 'size': len(blob)})
        return {'transactions': len(self.transactions), 'alerts': len(self.alerts)}

    def _detect_suspicious(self, data: bytes, flow: TcpStream) -> None:
        low = data.lower()
        for ua in UA_SUSPICIOUS:
            if ua.encode() in low:
                self.alerts.append({'type': 'suspicious_user_agent', 'flow': flow.key.label(), 'detail': ua, 'severity': 'high'})
        for cmd in CMD_SUSPICIOUS:
            if cmd.encode() in low:
                self.alerts.append({'type': 'suspicious_command', 'flow': flow.key.label(), 'detail': cmd, 'severity': 'critical', 'mitre': ['T1059.001']})
        b64_candidates = re.findall(b'[A-Za-z0-9+/=]{60,}', data)
        for b in b64_candidates[:5]:
            try:
                dec = base64.b64decode(b, validate=True)
                if dec[:2] == b'MZ' or b'http' in dec.lower() or b'powershell' in dec.lower():
                    self.alerts.append({'type': 'base64_payload', 'flow': flow.key.label(), 'decoded_preview': dec[:80].decode('latin-1', errors='replace'), 'severity': 'high', 'mitre': ['T1027']})
            except Exception:
                continue

    def _carve_from_payload(self, data: bytes) -> list[tuple[str, bytes]]:
        out = []
        for magic, ext in HTTP_MAGIC_PATTERNS:
            idx = data.find(magic)
            if idx < 0 or idx < 16:
                continue
            blob = data[idx:idx + min(4096, len(data) - idx)]
            out.append((f'payload_{idx:#x}.{ext}', blob))
        return out
__all__ = ['StreamReassembler', 'TcpStream', 'FlowKey', 'HttpCarver', 'HttpTransaction', 'parse_http_stream']
