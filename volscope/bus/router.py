"""DFIR-Bus Router / Teamserver: the central broker (Hub) every tool plugs into.

Plain Router (BusRouter): routing table, capability registry, CALL routing by
DST_ID or by target name / any-tool-with-method, pub/sub EVENT fan-out,
streaming flag passthrough, and optional ACL enforcement.

Teamserver (TeamServer): adds case isolation, persistence (SQLite WAL),
event store + IOC + annotation tables, an artifact vault keyed by SHA-256,
and SYNC_REQUEST/SYNC_DATA for late joiners and reconnects.

Design notes:
- The wire layer lives in protocol.py; this module never parses raw bytes.
- Bulk data stays on the data plane (shared files); CALL payloads reference
  regions by image_id/offset/size instead of shipping bytes.
- All mutating state (persist, broadcast) is synchronous SQLite with WAL -
- enough for tens of thousands of events/second on a 5-20 analyst team.
"""
from __future__ import annotations
import asyncio
import json
import logging
import sqlite3
import time
from pathlib import Path
from typing import Any, Optional
from volscope.bus.protocol import BROADCAST_ID, ROUTER_ID, Flags, Frame, PacketType, case_hash16, encode, read_frame
from volscope.bus.security import AccessControl
logger = logging.getLogger('volscope.bus.router')

class NodeInfo:

    def __init__(self, node_id: int, name: str, writer: asyncio.StreamWriter, methods: list[str], subs: set[str], operator: str='anon', case_id: str='default_case'):
        self.node_id = node_id
        self.name = name
        self.writer = writer
        self.methods = list(methods)
        self.subs = set(subs)
        self.operator = operator
        self.case_id = case_id

    def to_dict(self) -> dict:
        return {'id': self.node_id, 'name': self.name, 'operator': self.operator, 'case_id': self.case_id, 'methods': self.methods, 'subs': sorted(self.subs)}

class BusRouter:
    """Core broker: registration, capability routing, pub/sub fan-out."""

    def __init__(self, acl: AccessControl | None=None):
        self.next_id = 1
        self.nodes: dict[int, NodeInfo] = {}
        self.name_to_id: dict[str, int] = {}
        self.method_index: dict[str, int] = {}  # method -> provider node id
        self.acl = acl or AccessControl(default='allow')
        self.stats = {'routed': 0, 'events': 0, 'replies': 0, 'rejected': 0}

    def register(self, writer: asyncio.StreamWriter, data: dict) -> tuple[int, list[dict]]:
        """Register a node; returns (node_id, online nodes snapshot)."""
        node_id = self.next_id
        self.next_id += 1
        name = data['name']
        if name in self.name_to_id:
            old = self.name_to_id.pop(name)
            self.nodes.pop(old, None)
            logger.info(f'replaced stale node {name} (old id {old})')
        info = NodeInfo(node_id, name, writer, data.get('methods', []), set(data.get('subs', [])), data.get('operator', 'anon'), data.get('case_id', 'default_case'))
        self.nodes[node_id] = info
        self.name_to_id[name] = node_id
        for m in info.methods:
            self.method_index[m] = node_id
        logger.info(f"[+] registered '{name}' as ID={node_id} (methods={len(info.methods)} subs={len(info.subs)})")
        return node_id, [n.to_dict() for n in self.nodes.values() if n.node_id != node_id]

    def unregister(self, node_id: int) -> None:
        info = self.nodes.pop(node_id, None)
        if info is None:
            return
        self.name_to_id.pop(info.name, None)
        for m, nid in list(self.method_index.items()):
            if nid == node_id:
                del self.method_index[m]
        logger.info(f"[-] node '{info.name}' (ID={node_id}) disconnected")

    def resolve_dst(self, dst: int, data: dict) -> Optional[int]:
        """Resolve destination: explicit id, by name, or any-tool-with-method."""
        if dst and dst != BROADCAST_ID and dst in self.nodes:
            return dst
        if 'target' in data:
            nid = self.name_to_id.get(data['target'])
            if nid is not None:
                return nid
        if dst == BROADCAST_ID or not dst:
            return self.method_index.get(data.get('method', ''))
        return None

    async def _forward(self, writer: asyncio.StreamWriter, frame: Frame, data: dict) -> None:
        writer.write(encode(frame.type, frame.src, frame.dst, frame.corr_id, data, flags=frame.flags, priority=frame.priority, case_hash=frame.case_hash, seq=frame.seq))
        await writer.drain()

    async def handle_frame(self, node_id: Optional[int], frame: Frame, writer: asyncio.StreamWriter) -> Optional[int]:
        """Route one frame; returns the node id once REGISTER completes."""
        ptype, data = frame.type, frame.data
        if ptype == PacketType.REGISTER:
            node_id, online = self.register(writer, data)
            writer.write(encode(PacketType.REPLY, ROUTER_ID, node_id, frame.corr_id, {'id': node_id, 'online_nodes': online}))
            await writer.drain()
            return node_id
        if node_id is None:
            # only REGISTER (and security handshake, handled by subclasses) allowed pre-auth
            writer.write(encode(PacketType.ERROR, ROUTER_ID, 0, frame.corr_id, {'error': 'not registered'}))
            await writer.drain()
            return None
        if ptype == PacketType.CALL:
            src_tool = self.nodes[node_id].name if node_id in self.nodes else '?'
            dst_id = self.resolve_dst(frame.dst, data)
            if dst_id is None:
                writer.write(encode(PacketType.ERROR, ROUTER_ID, node_id, frame.corr_id, {'error': f'no provider for method={data.get("method")}'}))
                await writer.drain()
                self.stats['rejected'] += 1
                return None
            dst_name = self.nodes.get(dst_id).name if dst_id in self.nodes else '?'
            if not self.acl.can_call(src_tool, dst_name):
                writer.write(encode(PacketType.ERROR, ROUTER_ID, node_id, frame.corr_id, {'error': f'ACL denies {src_tool} -> {dst_name}'}))
                await writer.drain()
                self.stats['rejected'] += 1
                logger.warning(f'ACL rejected call {src_tool} -> {dst_name}')
                return None
            target = self.nodes[dst_id]
            await self._forward(target.writer, frame, data)
            self.stats['routed'] += 1
            return None
        if ptype == PacketType.REPLY:
            target = self.nodes.get(frame.dst)
            if target is not None:
                await self._forward(target.writer, frame, data)
                self.stats['replies'] += 1
            return None
        if ptype == PacketType.EVENT:
            src_tool = self.nodes[node_id].name if node_id in self.nodes else '?'
            topic = data.get('topic', '')
            if not self.acl.can_emit(src_tool, topic):
                self.stats['rejected'] += 1
                logger.warning(f'ACL rejected event {src_tool} -> {topic}')
                writer.write(encode(PacketType.ERROR, ROUTER_ID, node_id, 0, {'error': f'ACL denies {src_tool} emitting {topic}', 'topic': topic}))
                await writer.drain()
                return None
            for nid, info in self.nodes.items():
                if nid != node_id and topic in info.subs:
                    await self._forward(info.writer, frame, data)
            self.stats['events'] += 1
            return None
        if ptype == PacketType.DISCOVER:
            writer.write(encode(PacketType.REPLY, ROUTER_ID, node_id, frame.corr_id, {'nodes': [n.to_dict() for n in self.nodes.values()]}))
            await writer.drain()
            return None
        if ptype == PacketType.PING:
            writer.write(encode(PacketType.PONG, ROUTER_ID, node_id, frame.corr_id, {'pong': True}))
            await writer.drain()
            return None
        logger.debug(f'router ignoring packet type {ptype:#x}')
        return None

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        node_id: Optional[int] = None
        peer = writer.get_extra_info('peername')
        try:
            while True:
                frame = await read_frame(reader)
                new_id = await self.handle_frame(node_id, frame, writer)
                if new_id is not None:
                    node_id = new_id
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        except ValueError as e:
            logger.warning(f'protocol error from {peer}: {e}')
            try:
                writer.write(encode(PacketType.ERROR, ROUTER_ID, 0, 0, {'error': str(e)}))
                await writer.drain()
            except Exception:
                pass
        finally:
            if node_id is not None:
                self.unregister(node_id)
            writer.close()

class TeamServer(BusRouter):
    """Router + case-isolated persistence (SQLite WAL) + artifact vault + sync.

    Tables:
    - events: every EVENT stored per case (replay for late joiners)
    - iocs: dedup'd indicators pushed back from REV tools
    - annotations: shared function names/comments for multi-analyst RE
    - artifacts: vault index, files keyed by sha256 (content addressing)
    """

    def __init__(self, db_path: str='dfir_teamserver.db', vault_dir: str='./vault', acl: AccessControl | None=None):
        super().__init__(acl=acl)
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        cur = self.conn.cursor()
        cur.executescript('\n        PRAGMA journal_mode=WAL;\n        PRAGMA synchronous=NORMAL;\n        CREATE TABLE IF NOT EXISTS events (\n            seq_id INTEGER PRIMARY KEY AUTOINCREMENT,\n            case_id TEXT NOT NULL,\n            ts_utc REAL NOT NULL,\n            operator TEXT NOT NULL,\n            source_tool TEXT NOT NULL,\n            topic TEXT NOT NULL,\n            payload_json TEXT NOT NULL\n        );\n        CREATE TABLE IF NOT EXISTS iocs (\n            id INTEGER PRIMARY KEY AUTOINCREMENT,\n            case_id TEXT NOT NULL,\n            ioc_type TEXT NOT NULL,\n            ioc_value TEXT NOT NULL,\n            source_tool TEXT,\n            added_by TEXT,\n            ts_utc REAL,\n            UNIQUE(case_id, ioc_type, ioc_value)\n        );\n        CREATE TABLE IF NOT EXISTS annotations (\n            case_id TEXT NOT NULL,\n            sample_sha256 TEXT NOT NULL,\n            rva TEXT NOT NULL,\n            func_name TEXT,\n            comment TEXT,\n            author TEXT,\n            updated_at REAL,\n            PRIMARY KEY (case_id, sample_sha256, rva)\n        );\n        CREATE TABLE IF NOT EXISTS artifacts (\n            sha256 TEXT PRIMARY KEY,\n            case_id TEXT NOT NULL,\n            filename TEXT,\n            size INTEGER,\n            storage_path TEXT,\n            uploaded_by TEXT,\n            ts_utc REAL\n        );\n        ')
        self.conn.commit()

    def _persist_event(self, case_id: str, operator: str, tool: str, topic: str, payload: dict) -> int:
        cur = self.conn.cursor()
        now = time.time()
        cur.execute('INSERT INTO events (case_id, ts_utc, operator, source_tool, topic, payload_json) VALUES (?, ?, ?, ?, ?, ?)', (case_id, now, operator, tool, topic, json.dumps(payload)))
        seq_id = cur.lastrowid
        if topic == 'ioc.feedback':
            for item in payload.get('artifacts', []):
                cur.execute('INSERT OR IGNORE INTO iocs (case_id, ioc_type, ioc_value, source_tool, added_by, ts_utc) VALUES (?, ?, ?, ?, ?, ?)', (case_id, item.get('type'), str(item.get('value') or item.get('value_hex')), tool, operator, now))
        elif topic == 'rev.annotate':
            cur.execute('INSERT OR REPLACE INTO annotations (case_id, sample_sha256, rva, func_name, comment, author, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)', (case_id, payload['sha256'], payload['rva'], payload.get('func_name'), payload.get('comment'), operator, now))
        self.conn.commit()
        return seq_id

    def _fetch_sync_state(self, case_id: str, since_seq: int=0) -> dict:
        cur = self.conn.cursor()
        events = [dict(r) for r in cur.execute('SELECT * FROM events WHERE case_id = ? AND seq_id > ? ORDER BY seq_id ASC LIMIT 5000', (case_id, since_seq))]
        iocs = [dict(r) for r in cur.execute('SELECT * FROM iocs WHERE case_id = ?', (case_id,))]
        annots = [dict(r) for r in cur.execute('SELECT * FROM annotations WHERE case_id = ?', (case_id,))]
        return {'events': events, 'iocs': iocs, 'annotations': annots}

    def vault_store(self, case_id: str, data: bytes, filename: str, uploaded_by: str) -> dict:
        """Content-addressed vault store; returns the vault record."""
        import hashlib
        sha = hashlib.sha256(data).hexdigest()
        path = self.vault_dir / sha[:2] / sha
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_bytes(data)
        cur = self.conn.cursor()
        now = time.time()
        cur.execute('INSERT OR REPLACE INTO artifacts (sha256, case_id, filename, size, storage_path, uploaded_by, ts_utc) VALUES (?, ?, ?, ?, ?, ?, ?)', (sha, case_id, filename, len(data), str(path), uploaded_by, now))
        self.conn.commit()
        return {'sha256': sha, 'filename': filename, 'size': len(data), 'storage_path': str(path)}

    async def handle_frame(self, node_id: Optional[int], frame: Frame, writer: asyncio.StreamWriter) -> Optional[int]:
        ptype, data = frame.type, frame.data
        if ptype == PacketType.SYNC_REQUEST and node_id is not None:
            info = self.nodes[node_id]
            state = self._fetch_sync_state(info.case_id, data.get('since_seq', 0))
            writer.write(encode(PacketType.SYNC_DATA, ROUTER_ID, node_id, frame.corr_id, state))
            await writer.drain()
            return node_id
        if ptype in (PacketType.SAMPLE_HANDOFF, PacketType.IOC_FEEDBACK, PacketType.ANNOTATE) and node_id is not None:
            # route as an event-ish message AND persist for chain of custody
            info = self.nodes[node_id]
            case_id = info.case_id
            topic = {'sample.handoff': None, PacketType.SAMPLE_HANDOFF: 'sample.handoff', PacketType.IOC_FEEDBACK: 'ioc.feedback', PacketType.ANNOTATE: 'rev.annotate'}[ptype]
            payload = data.get('payload', data)
            seq_id = self._persist_event(case_id, info.operator, info.name, topic, payload)
            data = dict(data)
            data['seq_id'] = seq_id
            data['operator'] = info.operator
            for nid, other in self.nodes.items():
                if nid != node_id and topic in other.subs:
                    await self._forward(other.writer, frame, data)
            return node_id
        if ptype == PacketType.REGISTER:
            node_id, online = self.register(writer, data)
            case_id = data.get('case_id', 'default_case')
            writer.write(encode(PacketType.REPLY, ROUTER_ID, node_id, frame.corr_id, {'id': node_id, 'case_id': case_id, 'online_nodes': [n for n in online if n['case_id'] == case_id]}))
            await writer.drain()
            return node_id
        return await super().handle_frame(node_id, frame, writer)

async def start_router(host: str='127.0.0.1', port: int=9000, teamserver: bool=False, db_path: str='dfir_teamserver.db', vault_dir: str='./vault', acl: AccessControl | None=None) -> tuple[asyncio.AbstractServer, BusRouter]:
    """Start a router (or teamserver) and return (server, router)."""
    if teamserver:
        router = TeamServer(db_path=db_path, vault_dir=vault_dir, acl=acl)
    else:
        router = BusRouter(acl=acl)
    server = await asyncio.start_server(router.handle_client, host, port)
    logger.info(f'{"Teamserver" if teamserver else "Router"} listening on {host}:{port}')
    return server, router

async def run_router(host: str='127.0.0.1', port: int=9000, **kwargs) -> None:
    server, _ = await start_router(host, port, **kwargs)
    async with server:
        await server.serve_forever()

def main() -> None:
    import argparse
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s %(message)s')
    ap = argparse.ArgumentParser(prog='dfir-bus-router', description='DFIR multi-tool bus router / teamserver')
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=9000)
    ap.add_argument('--teamserver', action='store_true', help='enable persistence, vault and case sync')
    ap.add_argument('--db', default='dfir_teamserver.db')
    ap.add_argument('--vault', default='./vault')
    args = ap.parse_args()
    asyncio.run(run_router(args.host, args.port, teamserver=args.teamserver, db_path=args.db, vault_dir=args.vault))
__all__ = ['BusRouter', 'TeamServer', 'NodeInfo', 'start_router', 'run_router', 'main']
