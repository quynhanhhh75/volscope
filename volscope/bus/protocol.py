"""DFIR-Bus: Message Bus / Hub-and-Spoke protocol for multi-tool forensics.

Architecture:
- Router / Broker (Hub): central coordinator over TCP or Unix socket.
  Keeps routing table tool_name -> socket and capability registry.
- Tool Node (Spoke): each tool connects to the Router, sends REGISTER with
  its name and the methods/events it can handle, then can call other tools
  and receive calls/events from them.

Wire format (24-byte header):

 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         MAGIC (0x4D54)        |    VERSION    |     TYPE      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    FLAGS      |    PRIORITY   |           SRC_ID              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           DST_ID              |           CASE_HASH           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        CORRELATION_ID                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            SEQ                                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        PAYLOAD_LENGTH                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        PAYLOAD (JSON / raw)                   |
+---------------------------------------------------------------+

Control plane (this protocol) carries metadata, commands, addresses and
small results; the data plane (shared memory / mmap of the same dump file)
carries bulk binary. A CALL payload may reference a region as
{"image_id": "mem01", "offset": 1048576, "size": 4096} instead of shipping
the bytes.
"""
from __future__ import annotations
import asyncio
import json
import struct
from dataclasses import dataclass, field
from typing import Any

MAGIC = 0x4D54  # "MT" - Multi-Tool
VERSION = 1
HDR_FMT = '!HBBBBHHHIII'  # magic(2) ver(1) type(1) flags(1) prio(1) src(2) dst(2) case(2) corr(4) seq(4) length(4)
HDR_SIZE = struct.calcsize(HDR_FMT)
assert HDR_SIZE == 24, f'header must be 24 bytes, got {HDR_SIZE}'
MAX_PAYLOAD = 8 * 1024 * 1024  # hard cap: reject absurd lengths before readexactly

BROADCAST_ID = 0xFFFF  # DST_ID: let the Router pick any tool with the method
ROUTER_ID = 0

class PacketType:
    """Packet types on the wire."""
    REGISTER = 0x01       # node -> router: name + methods + subs
    DISCOVER = 0x02        # node -> router: who is online with what
    CALL = 0x03           # node -> node (dst or BROADCAST_ID) RPC request
    REPLY = 0x04          # node -> node RPC response (same correlation id)
    EVENT = 0x05          # pub/sub fan-out to topic subscribers
    # teamserver extensions
    SYNC_REQUEST = 0x20   # node -> server: give me state since seq N
    SYNC_DATA = 0x21      # server -> node: historical events/iocs/annotations
    # DFIR <-> REV bridge extensions
    SAMPLE_HANDOFF = 0x10  # forensic -> REV: binary sample + context
    IOC_FEEDBACK = 0x11   # REV -> forensic: extracted indicators flow back
    ANNOTATE = 0x12       # REV <-> REV: function name/comment sync
    # security handshake
    HELLO = 0x30           # client -> router: name + client_nonce
    CHALLENGE = 0x31       # router -> client: server_nonce
    AUTH = 0x32            # client -> router: HMAC proof
    AUTH_OK = 0x33         # router -> client: node id granted
    PING = 0x40            # liveness probe
    PONG = 0x41
    ERROR = 0xFF           # protocol-level error reply

class Flags:
    """FLAG bitmask in the header."""
    STREAM_START = 0x01   # first frame of a streamed batch
    STREAM_DATA = 0x02    # intermediate frames (500 EPROCESS at a time)
    STREAM_END = 0x04     # last frame of a stream
    RAW_BINARY = 0x08     # payload is raw bytes, not JSON
    ENCRYPTED = 0x10      # payload encrypted with the session AES-GCM key
    COMPRESSED = 0x20     # payload zlib-compressed (applied before encrypt)

TYPE_NAMES = {v: k for k, v in vars(PacketType).items() if not k.startswith('_') and isinstance(v, int)}
FLAG_NAMES = {v: k for k, v in vars(Flags).items() if not k.startswith('_') and isinstance(v, int)}

@dataclass
class Frame:
    """Decoded protocol frame."""
    type: int = 0
    flags: int = 0
    priority: int = 4
    src: int = 0
    dst: int = 0
    case_hash: int = 0
    corr_id: int = 0
    seq: int = 0
    data: dict | bytes = field(default_factory=dict)

    def is_stream(self) -> bool:
        return bool(self.flags & (Flags.STREAM_START | Flags.STREAM_DATA | Flags.STREAM_END))

    def __repr__(self) -> str:
        tname = TYPE_NAMES.get(self.type, hex(self.type))
        return f'Frame({tname} src={self.src} dst={self.dst} corr={self.corr_id} flags={self.flags:#x} seq={self.seq})'

def encode(ptype: int, src: int, dst: int, corr_id: int, data: dict | bytes, flags: int=0, priority: int=4, case_hash: int=0, seq: int=0) -> bytes:
    """Encode one protocol frame (header + payload)."""
    if isinstance(data, (bytes, bytearray)):
        payload = bytes(data)
    else:
        payload = json.dumps(data, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    if len(payload) > MAX_PAYLOAD:
        raise ValueError(f'payload {len(payload)} exceeds MAX_PAYLOAD {MAX_PAYLOAD}')
    header = struct.pack(HDR_FMT, MAGIC, VERSION, ptype, flags, priority, src, dst, case_hash, corr_id, seq, len(payload))
    return header + payload

def parse_header(raw: bytes) -> Frame:
    """Parse and validate a 24-byte header."""
    if len(raw) != HDR_SIZE:
        raise ValueError(f'header must be {HDR_SIZE} bytes, got {len(raw)}')
    magic, ver, ptype, flags, priority, src, dst, case_hash, corr_id, seq, length = struct.unpack(HDR_FMT, raw)
    if magic != MAGIC:
        raise ValueError(f'bad magic {magic:#x}')
    if ver != VERSION:
        raise ValueError(f'unsupported version {ver}')
    if length > MAX_PAYLOAD:
        raise ValueError(f'payload length {length} exceeds MAX_PAYLOAD')
    return Frame(type=ptype, flags=flags, priority=priority, src=src, dst=dst, case_hash=case_hash, corr_id=corr_id, seq=seq, data={'_length': length})

async def read_frame(reader: asyncio.StreamReader) -> Frame:
    """Read exactly one frame from an asyncio stream."""
    raw = await reader.readexactly(HDR_SIZE)
    frame = parse_header(raw)
    length = frame.data['_length']
    if length == 0:
        frame.data = {}
        return frame
    payload = await reader.readexactly(length)
    if frame.flags & Flags.RAW_BINARY:
        frame.data = payload
    else:
        try:
            frame.data = json.loads(payload.decode('utf-8'))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise ValueError(f'bad JSON payload: {e}') from e
    return frame

@dataclass
class ArtifactEnvelope:
    """Chain-of-custody wrapper for artifacts exchanged between tools.

    Every artifact flowing on the bus is wrapped so provenance is kept:
    case, evidence hash, source tool, timestamp, type, offset and data.
    """
    case_id: str = ''
    evidence_sha256: str = ''
    source_tool: str = ''
    timestamp_utc: str = ''
    artifact_type: str = ''
    offset: str = ''
    data: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {'case_id': self.case_id, 'evidence_sha256': self.evidence_sha256, 'source_tool': self.source_tool, 'timestamp_utc': self.timestamp_utc, 'artifact_type': self.artifact_type, 'offset': self.offset, 'data': self.data}

    @classmethod
    def from_dict(cls, d: dict) -> 'ArtifactEnvelope':
        return cls(case_id=d.get('case_id', ''), evidence_sha256=d.get('evidence_sha256', ''), source_tool=d.get('source_tool', ''), timestamp_utc=d.get('timestamp_utc', ''), artifact_type=d.get('artifact_type', ''), offset=d.get('offset', ''), data=d.get('data', {}))

def case_hash16(case_id: str) -> int:
    """Stable 16-bit case discriminator used in the header."""
    import hashlib
    return int.from_bytes(hashlib.sha256(case_id.encode('utf-8')).digest()[:2], 'big')

def _selfcheck() -> None:
    """Protocol self-check: header size roundtrip."""
    blob = encode(PacketType.CALL, 1, 2, 7, {'method': 'x'})
    frame = parse_header(blob[:HDR_SIZE])
    assert frame.src == 1 and frame.dst == 2 and frame.corr_id == 7

_selfcheck()
__all__ = ['MAGIC', 'VERSION', 'HDR_FMT', 'HDR_SIZE', 'MAX_PAYLOAD', 'BROADCAST_ID', 'ROUTER_ID', 'PacketType', 'Flags', 'TYPE_NAMES', 'FLAG_NAMES', 'Frame', 'encode', 'parse_header', 'read_frame', 'ArtifactEnvelope', 'case_hash16']
