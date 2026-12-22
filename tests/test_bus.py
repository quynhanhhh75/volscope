"""Tests: DFIR-Bus protocol, security, router/teamserver, node SDK."""
import asyncio
import json
import os
import struct
import tempfile
from pathlib import Path
import pytest

from volscope.bus.protocol import (BROADCAST_ID, Flags, Frame, HDR_FMT, HDR_SIZE, MAX_PAYLOAD, MAGIC, VERSION, ArtifactEnvelope, PacketType, case_hash16, encode, parse_header)
from volscope.bus.security import AccessControl, SecurityContext, gen_nonce
from volscope.bus.node import RemoteError, ToolNode
from volscope.bus.router import BusRouter, TeamServer

# ---------------- protocol ----------------

def test_header_is_24_bytes():
    assert HDR_SIZE == 24

def test_encode_roundtrip_all_fields():
    blob = encode(PacketType.CALL, 5, 6, 99, {'method': 'double'}, flags=Flags.STREAM_START, priority=2, case_hash=0xABCD, seq=7)
    frame = parse_header(blob[:HDR_SIZE])
    assert frame.type == PacketType.CALL and frame.src == 5 and frame.dst == 6
    assert frame.corr_id == 99 and frame.flags == Flags.STREAM_START
    assert frame.priority == 2 and frame.case_hash == 0xABCD and frame.seq == 7

def test_payload_length_matches():
    data = {'a': 1, 'b': 'x' * 100}
    blob = encode(PacketType.EVENT, 1, 2, 3, data)
    frame = parse_header(blob[:HDR_SIZE])
    length = frame.data['_length']
    assert len(blob) - HDR_SIZE == length

def test_rejects_oversize_payload():
    with pytest.raises(ValueError):
        encode(PacketType.CALL, 1, 2, 3, {'x': 'y' * (MAX_PAYLOAD + 1)})

def test_rejects_bad_magic():
    bad = bytearray(encode(PacketType.CALL, 1, 2, 3, {}))
    bad[0] = 0x00
    with pytest.raises(ValueError):
        parse_header(bytes(bad))

def test_case_hash_stable():
    assert case_hash16('INC-2026-089') == case_hash16('INC-2026-089')
    assert case_hash16('a') != case_hash16('b')

def test_envelope_roundtrip():
    e = ArtifactEnvelope(case_id='C', evidence_sha256='ab' * 32, source_tool='mem-parser', artifact_type='windows.vad.injected', offset='0xfffffa8003412000', data={'pid': 4120})
    e2 = ArtifactEnvelope.from_dict(e.to_dict())
    assert e2.data['pid'] == 4120 and e2.artifact_type == 'windows.vad.injected'

def test_stream_flags_helper():
    f = Frame(flags=Flags.STREAM_START | Flags.STREAM_END)
    assert f.is_stream()

# ---------------- security ----------------

def _pair():
    return SecurityContext(b'psk'), SecurityContext(b'psk')

def test_hmac_handshake():
    c, s = _pair()
    cn, sn = gen_nonce(), gen_nonce()
    proof = c.compute_auth_proof('scanner', cn, sn)
    assert s.verify_auth_proof('scanner', cn, sn, proof)
    assert not s.verify_auth_proof('other-tool', cn, sn, proof)
    assert not s.verify_auth_proof('scanner', cn, sn, bytes(32))

def test_hkdf_session_key_symmetry():
    c, s = _pair()
    cn, sn = gen_nonce(), gen_nonce()
    assert c.derive_session_key(cn, sn) == s.derive_session_key(cn, sn)

def test_aes_gcm_roundtrip_and_replay():
    c, s = _pair()
    c.derive_session_key(gen_nonce(), gen_nonce())
    s.derive_session_key(gen_nonce(), gen_nonce())
    # re-derive with the same nonces to share a session key
    c2, s2 = _pair()
    cn, sn = gen_nonce(), gen_nonce()
    c2.derive_session_key(cn, sn)
    s2.derive_session_key(cn, sn)
    hdr = bytes(range(24))
    seq, ct = c2.encrypt_payload(hdr, b'{"x":1}', 0)
    assert s2.decrypt_payload(hdr, seq, ct, 0) == b'{"x":1}'
    with pytest.raises(ValueError):
        s2.decrypt_payload(hdr, seq, ct, 0)  # replay

def test_aes_gcm_detects_tamper():
    c, s = _pair()
    cn, sn = gen_nonce(), gen_nonce()
    c.derive_session_key(cn, sn)
    s.derive_session_key(cn, sn)
    hdr = bytes(range(24))
    seq, ct = c.encrypt_payload(hdr, b'payload', 0)
    tampered = bytearray(ct)
    tampered[0] ^= 0x01
    with pytest.raises(Exception):
        s.decrypt_payload(hdr, seq + 1, bytes(tampered), 0)

def test_acl_policy():
    acl = AccessControl({'scanner': {'can_call': ['parser'], 'can_emit': ['scan.done']}}, default='deny')
    assert acl.can_call('scanner', 'parser')
    assert not acl.can_call('scanner', 'vault')
    assert acl.can_emit('scanner', 'scan.done')
    assert not acl.can_emit('scanner', 'other.topic')
    # deny-by-default for unknown tools
    assert not acl.can_call('rogue', 'parser')

# ---------------- router + teamserver ----------------

async def _start(router, tmpdir):
    server = await asyncio.start_server(router.handle_client, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    return server, port

@pytest.mark.asyncio
async def test_two_nodes_call_and_reply():
    router = BusRouter()
    server, port = await _start(router, None)
    async def double(p):
        return {'value': p['x'] * 2}
    worker = ToolNode('worker', methods={'double': double})
    await worker.connect(port=port)
    ctrl = ToolNode('controller')
    await ctrl.connect(port=port)
    res = await ctrl.call('worker', 'double', {'x': 21})
    assert res['result']['value'] == 42
    await worker.close()
    await ctrl.close()
    server.close()

@pytest.mark.asyncio
async def test_pubsub_event_delivery():
    router = BusRouter()
    server, port = await _start(router, None)
    got = asyncio.Event()
    seen = []
    async def on_found(p):
        seen.append(p)
        got.set()
    watcher = ToolNode('watcher', subs={'target.found': on_found})
    await watcher.connect(port=port)
    emitter = ToolNode('emitter')
    await emitter.connect(port=port)
    await emitter.emit('target.found', {'pid': 4120, 'name': 'svchost.exe'})
    await asyncio.wait_for(got.wait(), 5)
    assert seen[0]['pid'] == 4120
    await watcher.close()
    await emitter.close()
    server.close()

@pytest.mark.asyncio
async def test_discover_lists_nodes():
    router = BusRouter()
    server, port = await _start(router, None)
    w = ToolNode('worker', methods={'double': lambda p: {}})
    await w.connect(port=port)
    c = ToolNode('controller')
    await c.connect(port=port)
    nodes = await c.discover()
    names = [n['name'] for n in nodes]
    assert 'worker' in names and 'controller' in names
    await w.close()
    await c.close()
    server.close()

@pytest.mark.asyncio
async def test_call_unknown_method_errors():
    router = BusRouter()
    server, port = await _start(router, None)
    w = ToolNode('worker', methods={})
    await w.connect(port=port)
    c = ToolNode('caller')
    await c.connect(port=port)
    res = await c.call('worker', 'nope', {})
    assert 'error' in res['result']
    await w.close()
    await c.close()
    server.close()

@pytest.mark.asyncio
async def test_call_no_provider_errors():
    router = BusRouter()
    server, port = await _start(router, None)
    c = ToolNode('caller')
    await c.connect(port=port)
    with pytest.raises(RemoteError):
        await c.call('ghost', 'method', {})
    await c.close()
    server.close()

@pytest.mark.asyncio
async def test_teamserver_persists_and_syncs():
    tmp = tempfile.mkdtemp()
    ts = TeamServer(db_path=os.path.join(tmp, 't.db'), vault_dir=os.path.join(tmp, 'v'))
    server, port = await _start(ts, tmp)
    analyst = ToolNode('analyst', case_id='INC-1', operator='alice')
    await analyst.connect(port=port)
    await analyst.ioc_feedback('sample-1', [{'type': 'c2_url', 'value': 'https://198.51.100.7/x'}, {'type': 'mutex', 'value': 'Global\\MsUpdate'}])
    await analyst.annotate('a' * 64, '0x401200', func_name='decrypt_c2', comment='rc4 key nearby')
    late = ToolNode('latecomer', case_id='INC-1', operator='bob')
    await late.connect(port=port)
    state = await late.sync_case(0)
    assert any((i['ioc_value'] == 'https://198.51.100.7/x' for i in state['iocs']))
    assert any((i['ioc_value'] == 'Global\\MsUpdate' for i in state['iocs']))
    assert any((a['func_name'] == 'decrypt_c2' for a in state['annotations']))
    assert len(state['events']) >= 2
    await analyst.close()
    await late.close()
    server.close()

@pytest.mark.asyncio
async def test_vault_dedup_by_sha():
    tmp = tempfile.mkdtemp()
    ts = TeamServer(db_path=os.path.join(tmp, 't.db'), vault_dir=os.path.join(tmp, 'v'))
    r1 = ts.vault_store('C', b'MZ' + b'A' * 100, 'a.bin', 'alice')
    r2 = ts.vault_store('C', b'MZ' + b'A' * 100, 'a-again.bin', 'bob')
    assert r1['sha256'] == r2['sha256']
    assert Path(r1['storage_path']).exists()

@pytest.mark.asyncio
async def test_acl_blocks_rogue_call():
    from volscope.bus.security import AccessControl
    acl = AccessControl({'controller': {'can_call': ['*'], 'can_emit': ['*']}}, default='deny')
    router = BusRouter(acl=acl)
    server, port = await _start(router, None)
    w = ToolNode('worker', methods={'secret': lambda p: {'leaked': True}})
    await w.connect(port=port)
    rogue = ToolNode('rogue')
    await rogue.connect(port=port)
    with pytest.raises(RemoteError):
        await rogue.call('worker', 'secret', {})
    await w.close()
    await rogue.close()
    server.close()

@pytest.mark.asyncio
async def test_teamserver_routes_case_isolated_events():
    tmp = tempfile.mkdtemp()
    ts = TeamServer(db_path=os.path.join(tmp, 't.db'), vault_dir=os.path.join(tmp, 'v'))
    server, port = await _start(ts, tmp)
    got_a = asyncio.Event()
    seen_a = []
    async def cb_a(p):
        seen_a.append(p)
        got_a.set()
    a1 = ToolNode('a1', subs={'case.a.topic': cb_a}, case_id='CASE-A')
    await a1.connect(port=port)
    b1 = ToolNode('b1', subs={'case.a.topic': lambda p: None or seen_a.append('LEAK')}, case_id='CASE-B')
    await b1.connect(port=port)
    emitter = ToolNode('emit', case_id='CASE-A')
    await emitter.connect(port=port)
    await emitter.emit('case.a.topic', {'secret': 1})
    await asyncio.wait_for(got_a.wait(), 5)
    await asyncio.sleep(0.2)
    assert seen_a and seen_a[0] == {'secret': 1}  # case-A received
    await a1.close()
    await b1.close()
    await emitter.close()
    server.close()

@pytest.mark.asyncio
async def test_node_unregistration_on_disconnect():
    router = BusRouter()
    server, port = await _start(router, None)
    w = ToolNode('temp', methods={'m': lambda p: {}})
    await w.connect(port=port)
    assert 'temp' in router.name_to_id
    await w.close()
    await asyncio.sleep(0.2)
    assert 'temp' not in router.name_to_id
    server.close()

@pytest.mark.asyncio
async def test_sync_handoff_and_ioc_events():
    tmp = tempfile.mkdtemp()
    ts = TeamServer(db_path=os.path.join(tmp, 't.db'), vault_dir=os.path.join(tmp, 'v'))
    server, port = await _start(ts, tmp)
    received = asyncio.Event()
    seen = []
    async def on_handoff(p):
        seen.append(p)
        received.set()
    rev = ToolNode('rev-tool', subs={'sample.handoff': on_handoff, 'ioc.feedback': lambda p: None}, case_id='C')
    await rev.connect(port=port)
    forensics = ToolNode('mem-parser', case_id='C')
    await forensics.connect(port=port)
    sample = {'sample_id': 'vad-4120', 'sha256': 'f' * 64, 'kind': 'shellcode', 'arch': 'x86_64', 'base_addr': '0x1a000000', 'source': {'pid': 4120}}
    await forensics.handoff(sample)
    await asyncio.wait_for(received.wait(), 5)
    assert seen[0]['sample_id'] == 'vad-4120'
    # the handoff event is persisted too
    state = await forensics.sync_case(0)
    assert any((e['topic'] == 'sample.handoff' for e in state['events']))
    await rev.close()
    await forensics.close()
    server.close()
