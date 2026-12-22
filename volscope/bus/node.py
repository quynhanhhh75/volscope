"""DFIR-Bus Python Node SDK: plug any tool into the router as a Spoke.

ToolNode:
- connect(): TCP or Unix-socket connect, REGISTER with name + methods + subs
- call(target, method, params): RPC to another tool (waits for REPLY)
- call_any(method, params): router picks any provider of the method
- emit(topic, payload): publish an event to topic subscribers
- stream(target, method, params, frames): stream batches with STREAM flags
- handoff(sample): push a binary sample/context to REV tools
- ioc_feedback(artifacts): push extracted indicators back to forensics
- annotate(sha256, rva, ...): sync function names/comments between RE tools
- ping(): liveness probe

The recv loop resolves pending futures by correlation id; incoming CALLs are
dispatched to registered async handlers; incoming EVENTs fan out to topic
callbacks. Heavy handlers should be async so they never block the loop.
"""
from __future__ import annotations
import asyncio
import base64
import logging
import time
from typing import Any, Awaitable, Callable
from volscope.bus.protocol import BROADCAST_ID, Flags, Frame, PacketType, case_hash16, encode, read_frame
logger = logging.getLogger('volscope.bus.node')

Handler = Callable[[dict], Awaitable[dict | None]]

class ToolNode:
    """SDK base for every tool that plugs into the bus."""

    def __init__(self, name: str, methods: dict[str, Handler] | None=None, subs: dict[str, Handler] | None=None, operator: str='anon', case_id: str='default_case'):
        self.name = name
        self.node_id = 0
        self.methods: dict[str, Handler] = dict(methods or {})
        self.subs: dict[str, Handler] = dict(subs or {})
        self.pending: dict[int, asyncio.Future] = {}
        self._corr = 0
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.operator = operator
        self.case_id = case_id
        self._recv_task: asyncio.Task | None = None
        self._closed = False

    # --- lifecycle ---
    async def connect(self, host: str='127.0.0.1', port: int=9000, path: str | None=None) -> dict:
        """Connect + REGISTER; returns the router's reply (id + peers)."""
        if path:
            self.reader, self.writer = await asyncio.open_unix_connection(path)
        else:
            self.reader, self.writer = await asyncio.open_connection(host, port)
        self._recv_task = asyncio.create_task(self._recv_loop())
        reply = await self._send_and_wait(PacketType.REGISTER, 0, {'name': self.name, 'methods': list(self.methods.keys()), 'subs': list(self.subs.keys()), 'operator': self.operator, 'case_id': self.case_id}, case_hash=case_hash16(self.case_id))
        self.node_id = reply.get('id', 0)
        logger.info(f'node {self.name!r} connected as ID={self.node_id}')
        return reply

    async def close(self) -> None:
        self._closed = True
        if self._recv_task:
            self._recv_task.cancel()
        if self.writer:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except Exception:
                pass

    # --- outgoing ---
    async def call(self, target_tool: str, method: str, params: dict | None=None, timeout: float=30.0) -> Any:
        """RPC to a named tool; raises on error payloads."""
        return await self._send_and_wait(PacketType.CALL, 0, {'target': target_tool, 'method': method, 'params': params or {}}, timeout=timeout, case_hash=case_hash16(self.case_id))

    async def call_any(self, method: str, params: dict | None=None, timeout: float=30.0) -> Any:
        """Let the router pick any tool that provides `method`."""
        return await self._send_and_wait(PacketType.CALL, BROADCAST_ID, {'method': method, 'params': params or {}}, timeout=timeout, case_hash=case_hash16(self.case_id))

    async def discover(self) -> list[dict]:
        """Ask the router who is online and what they provide."""
        return (await self._send_and_wait(PacketType.DISCOVER, 0, {}, case_hash=case_hash16(self.case_id))).get('nodes', [])

    async def emit(self, topic: str, payload: dict) -> None:
        """Publish an event; router fans out to subscribers of the topic."""
        await self._send(PacketType.EVENT, 0, {'topic': topic, 'payload': payload}, case_hash=case_hash16(self.case_id))

    async def stream(self, target_tool: str, method: str, params: dict, frames: list[bytes | dict], batch_flags: tuple[int, int, int]=(Flags.STREAM_START, Flags.STREAM_DATA, Flags.STREAM_END)) -> Any:
        """Stream a list of frames (raw bytes or dicts) to a tool method.

        The first frame carries STREAM_START, the last STREAM_END; the final
        frame also waits for the REPLY so the caller gets the consumer's
        aggregate result.
        """
        n = len(frames)
        for i, item in enumerate(frames):
            flag = batch_flags[0] if i == 0 else (batch_flags[2] if i == n - 1 else batch_flags[1])
            data = {'target': target_tool, 'method': method, 'params': params, 'frame_index': i}
            if isinstance(item, (bytes, bytearray)):
                await self._send(PacketType.CALL, 0, data, flags=flag | Flags.RAW_BINARY, raw=bytes(item), case_hash=case_hash16(self.case_id))
            else:
                data['item'] = item
                await self._send(PacketType.CALL, 0, data, flags=flag, case_hash=case_hash16(self.case_id))
        return await self._send_and_wait(PacketType.CALL, 0, {'target': target_tool, 'method': method, 'params': params, 'stream_done': True}, case_hash=case_hash16(self.case_id))

    async def handoff(self, sample: dict) -> None:
        """SAMPLE_HANDOFF: push a sample/context to REV tools (0x10).

        Fire-and-forget: the teamserver fans the sample out to subscribers
        and persists it for chain of custody; no reply is expected.
        """
        await self._send(PacketType.SAMPLE_HANDOFF, BROADCAST_ID, sample, case_hash=case_hash16(self.case_id))

    async def ioc_feedback(self, from_sample: str, artifacts: list[dict]) -> None:
        """IOC_FEEDBACK: push extracted indicators back to forensics (0x11)."""
        await self._send(PacketType.IOC_FEEDBACK, BROADCAST_ID, {'from_sample': from_sample, 'artifacts': artifacts}, case_hash=case_hash16(self.case_id))

    async def annotate(self, sha256: str, rva: str, func_name: str | None=None, comment: str | None=None) -> None:
        """ANNOTATE: sync function naming/comments across RE tools (0x12)."""
        await self._send(PacketType.ANNOTATE, BROADCAST_ID, {'sha256': sha256, 'rva': rva, 'func_name': func_name, 'comment': comment}, case_hash=case_hash16(self.case_id))

    async def sync_case(self, since_seq: int=0) -> dict:
        """SYNC_REQUEST: pull stored case state (events/iocs/annotations)."""
        return await self._send_and_wait(PacketType.SYNC_REQUEST, 0, {'since_seq': since_seq}, case_hash=case_hash16(self.case_id))

    async def ping(self) -> Any:
        return await self._send_and_wait(PacketType.PING, 0, {}, timeout=5.0)

    # --- plumbing ---
    async def _send(self, ptype: int, dst: int, data: dict, flags: int=0, raw: bytes | None=None, case_hash: int=0) -> None:
        if self.writer is None:
            raise RuntimeError('node not connected')
        payload = raw if raw is not None and flags & Flags.RAW_BINARY else data
        if raw is not None and not flags & Flags.RAW_BINARY:
            data['raw_b64'] = base64.b64encode(raw).decode('ascii')
        self.writer.write(encode(ptype, self.node_id, dst, 0, payload, flags=flags, case_hash=case_hash))
        await self.writer.drain()

    async def _send_and_wait(self, ptype: int, dst: int, data: dict, timeout: float=30.0, case_hash: int=0, flags: int=0) -> Any:
        if self.writer is None:
            raise RuntimeError('node not connected')
        self._corr += 1
        cid = self._corr
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self.pending[cid] = fut
        self.writer.write(encode(ptype, self.node_id, dst, cid, data, flags=flags, case_hash=case_hash))
        await self.writer.drain()
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self.pending.pop(cid, None)

    async def _recv_loop(self) -> None:
        assert self.reader is not None
        try:
            while not self._closed:
                frame = await read_frame(self.reader)
                await self._dispatch(frame)
        except (asyncio.IncompleteReadError, ConnectionResetError):
            for fut in self.pending.values():
                if not fut.done():
                    fut.set_exception(ConnectionError('bus disconnected'))
        except asyncio.CancelledError:
            pass

    async def _dispatch(self, frame: Frame) -> None:
        ptype, data, cid = frame.type, frame.data, frame.corr_id
        if ptype == PacketType.REPLY and cid in self.pending:
            fut = self.pending.pop(cid)
            if not fut.done():
                fut.set_result(data)
        elif ptype == PacketType.ERROR and cid in self.pending:
            fut = self.pending.pop(cid)
            if not fut.done():
                fut.set_exception(RemoteError(data.get('error', 'remote error')))
        elif ptype == PacketType.ERROR:
            # unsolicited error (e.g. ACL rejected an emit with corr 0)
            logger.warning(f'bus error: {data.get("error", "?")}')
        elif ptype == PacketType.CALL:
            await self._handle_call(frame)
        elif ptype == PacketType.EVENT:
            topic = data.get('topic', '') if isinstance(data, dict) else ''
            payload = data.get('payload', {}) if isinstance(data, dict) else {}
            cb = self.subs.get(topic)
            if cb:
                asyncio.create_task(self._safe_call(cb, payload))
        elif ptype == PacketType.SYNC_DATA and cid in self.pending:
            fut = self.pending.pop(cid)
            if not fut.done():
                fut.set_result(data)
        elif ptype == PacketType.SAMPLE_HANDOFF:
            payload = data.get('payload', data) if isinstance(data, dict) else {}
            for topic in ('sample.handoff',):
                cb = self.subs.get(topic)
                if cb:
                    asyncio.create_task(self._safe_call(cb, payload))
        elif ptype == PacketType.IOC_FEEDBACK:
            payload = data.get('payload', data) if isinstance(data, dict) else {}
            cb = self.subs.get('ioc.feedback')
            if cb:
                asyncio.create_task(self._safe_call(cb, payload))
        elif ptype == PacketType.ANNOTATE:
            payload = data.get('payload', data) if isinstance(data, dict) else {}
            cb = self.subs.get('rev.annotate')
            if cb:
                asyncio.create_task(self._safe_call(cb, payload))
        elif ptype == PacketType.PING:
            await self._send(PacketType.PONG, frame.src, {'pong': True})
        else:
            logger.debug(f'node {self.name} ignoring type {ptype:#x}')

    async def _handle_call(self, frame: Frame) -> None:
        data = frame.data if isinstance(frame.data, dict) else {}
        method = data.get('method', '')
        handler = self.methods.get(method)
        try:
            if handler is None:
                out = {'error': f'unknown method: {method}'}
            else:
                result = handler(data.get('params', {}) or {})
                out = await result if asyncio.iscoroutine(result) or asyncio.isfuture(result) else result
                if out is None:
                    out = {'ok': True}
        except Exception as e:
            logger.exception(f'handler {method} failed')
            out = {'error': str(e)}
        await self._reply(frame.src, frame.corr_id, out)

    async def _reply(self, dst: int, cid: int, out: dict) -> None:
        if self.writer is None:
            return
        self.writer.write(encode(PacketType.REPLY, self.node_id, dst, cid, {'result': out}, case_hash=case_hash16(self.case_id)))
        await self.writer.drain()

    async def _safe_call(self, cb: Handler, payload: dict) -> None:
        try:
            result = cb(payload)
            if asyncio.iscoroutine(result):
                await result
        except Exception:
            logger.exception('subscriber callback failed')

class RemoteError(Exception):
    """Error payload returned by the router or a remote tool."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message
__all__ = ['ToolNode', 'RemoteError', 'Handler']
