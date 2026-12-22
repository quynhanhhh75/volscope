"""DFIR-Bus: Hub-and-Spoke message bus for multi-tool forensics.

volscope.bus exposes:
- protocol: 24-byte binary wire format (REGISTER/DISCOVER/CALL/REPLY/EVENT
  + SAMPLE_HANDOFF/IOC_FEEDBACK/ANNOTATE + SYNC), streaming flags,
  RAW_BINARY payloads, case hash isolation
- security: HMAC challenge-response handshake, HKDF session keys,
  AES-256-GCM per-frame encryption with replay protection, ACLs
- router / TeamServer: central broker with capability routing, pub/sub,
  case-isolated SQLite WAL persistence, artifact vault, late-joiner sync
- node: Python ToolNode SDK (call / emit / stream / handoff / annotate)
- adapters: CLIToolAdapter, VolscopeBridge, EmuCoreBridge, Ghidra, Unicorn

Go SDK: volscope/bus/go-sdk (pure stdlib, bit-compatible header).

Run a router:      python -m volscope.bus.router [--teamserver]
Run the demo mesh: python -m volscope.bus.demo
"""
from volscope.bus.protocol import (BROADCAST_ID, Flags, Frame, HDR_SIZE, MAGIC, MAX_PAYLOAD, VERSION, ArtifactEnvelope, PacketType, encode, parse_header, read_frame, case_hash16)
from volscope.bus.security import AccessControl, SecurityContext, load_psk
from volscope.bus.router import BusRouter, TeamServer, start_router, run_router
from volscope.bus.node import RemoteError, ToolNode
__all__ = ['MAGIC', 'VERSION', 'HDR_SIZE', 'MAX_PAYLOAD', 'BROADCAST_ID', 'PacketType', 'Flags', 'Frame', 'ArtifactEnvelope', 'encode', 'parse_header', 'read_frame', 'case_hash16', 'AccessControl', 'SecurityContext', 'load_psk', 'BusRouter', 'TeamServer', 'start_router', 'run_router', 'ToolNode', 'RemoteError']
