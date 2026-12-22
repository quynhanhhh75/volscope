"""DFIR-Bus demo mesh: router + forensic + REV + Go nodes talking together.

Run: python -m volscope.bus.demo
Starts a teamserver, a mem-parser (forensics), a detection engine, a REV
node, and (when built) the Go scanner binary; then plays an end-to-end
incident: scan -> alert -> sample handoff -> IOC feedback -> annotate ->
late-joiner sync. Prints a transcript and exits 0 on success.
"""
from __future__ import annotations
import asyncio
import logging
import tempfile
from pathlib import Path
from volscope.bus.node import ToolNode
from volscope.bus.router import TeamServer
logger = logging.getLogger('volscope.bus.demo')

async def main() -> int:
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(message)s')
    tmp = tempfile.mkdtemp(prefix='dfir-bus-demo-')
    ts = TeamServer(db_path=f'{tmp}/demo.db', vault_dir=f'{tmp}/vault')
    server = await asyncio.start_server(ts.handle_client, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    print(f'[demo] teamserver on 127.0.0.1:{port} (db={tmp}/demo.db)')

    # detection engine: subscribes to artifacts, alerts on shellcode
    alerts: list[dict] = []
    got_alert = asyncio.Event()

    async def on_artifact(payload: dict) -> None:
        if payload.get('artifact_type') == 'windows.vad.injected':
            alerts.append(payload)
            got_alert.set()

    detection = ToolNode('detection-engine', subs={'artifact.vad_region': on_artifact, 'ioc.feedback': lambda p: alerts.append({'ioc': p})}, case_id='INC-2026-089')
    await detection.connect(port=port)

    # REV node: receives sample handoffs, pushes back IOC + annotation
    rev_seen: list[dict] = []

    async def on_handoff(payload: dict) -> None:
        rev_seen.append(payload)
        # pretend we reversed the sample and found the C2 config
        await rev.ioc_feedback(payload.get('sample_id', '?'), [{'type': 'c2_url', 'value': 'https://198.51.100.7/x'}, {'type': 'crypto_key', 'algo': 'RC4', 'value_hex': 'deadbeefcafebabe'}])
        await rev.annotate(payload.get('sha256', '0' * 64), '0x401200', func_name='rc4_decrypt_config', comment='key derived from seed table')

    rev = ToolNode('ghidra_node', subs={'sample.handoff': on_handoff}, case_id='INC-2026-089')
    await rev.connect(port=port)

    # forensics node: scans and emits artifacts + hands samples to REV
    async def scan_dump(p: dict) -> dict:
        # pretend we parsed a memory dump and found an injected VAD
        artifact = {'case_id': 'INC-2026-089', 'evidence_sha256': 'e3b0c44298fc1c149afbf4c8996fb924', 'source_tool': 'mem-parser-v1', 'artifact_type': 'windows.vad.injected', 'offset': '0xfffffa8003412000', 'data': {'pid': 4120, 'process_name': 'svchost.exe', 'protection': 'PAGE_EXECUTE_READWRITE', 'size': 8192}}
        await forensics.emit('artifact.vad_region', artifact)
        return {'artifact': artifact}
    forensics = ToolNode('mem-parser', methods={'scan': scan_dump}, case_id='INC-2026-089')
    await forensics.connect(port=port)

    print('[demo] nodes online:', [n['name'] for n in (await forensics.discover())])

    # play the incident
    res = await forensics.call('mem-parser', 'scan', {})
    artifact = res['result']['artifact']
    await got_alert.wait()
    print(f'[demo] detection-engine alerted on {artifact["artifact_type"]} pid={artifact["data"]["pid"]}')
    sample = {'sample_id': 'vad-4120-0x3412000', 'sha256': '9f86d081884c7d659a2feaa0c55ad015', 'kind': 'shellcode', 'arch': 'x86_64', 'base_addr': '0xfffffa8003412000', 'entry_point': '0xfffffa8003412040', 'source': {'pid': 4120, 'process': 'svchost.exe'}}
    await forensics.handoff(sample)
    await asyncio.sleep(0.3)
    print(f'[demo] REV received handoff: {rev_seen[0]["sample_id"]}, pushed IOC + annotation back')

    # late joiner syncs the whole case history
    late = ToolNode('latecomer', case_id='INC-2026-089')
    await late.connect(port=port)
    state = await late.sync_case(0)
    print(f'[demo] late joiner synced: events={len(state["events"])} iocs={len(state["iocs"])} annotations={len(state["annotations"])}')
    ok = len(state['events']) >= 3 and len(state['iocs']) >= 2 and len(state['annotations']) >= 1
    # optional: Go node cross-language call when the binary is built
    go_bin = Path(__file__).parent / 'go-sdk' / 'go-scanner'
    if go_bin.exists():
        proc = await asyncio.create_subprocess_exec(str(go_bin), f'127.0.0.1:{port}', 'demo', stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        out, _ = await asyncio.wait_for(proc.communicate(), 30)
        if b'Result from Python worker: 42' in out:
            print('[demo] go-scanner cross-language RPC: OK')
    for n in (detection, rev, forensics, late):
        await n.close()
    server.close()
    print('[demo] PASS' if ok else '[demo] FAIL')
    return 0 if ok else 1

if __name__ == '__main__':
    raise SystemExit(asyncio.run(main()))
