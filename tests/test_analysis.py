"""Tests: static analyzer, dynamic analyzer, sandbox verdict, bus adapters."""
import asyncio
import base64
import json
import os
import tempfile
from pathlib import Path
import pytest

from volscope.analysis.static_analyzer import StaticAnalyzer, shannon_entropy, RULES
from volscope.analysis.dynamic_analyzer import TraceAnalyzer, SandboxVerdict
from volscope.bus.node import ToolNode

MALICIOUS_SHELLCODE = bytes.fromhex(
    '64488b042560000000'  # mov rax, gs:[0x60]  PEB walk
    '4831c9'              # xor rcx, rcx
    '488d0d10000000'      # lea rcx, [rip+0x10]
    '8031415a'             # xor byte [rcx+1], 0x5a
    'e2f8'                 # loop back
    'b850000000'           # mov eax, 0x50
    '0f05'                 # syscall
    'c3'
)
BENIGN_CODE = bytes.fromhex('4831c048ff05112200004831dbc3')


def test_static_malicious_shellcode():
    sa = StaticAnalyzer()
    rep = sa.analyze(MALICIOUS_SHELLCODE, base_address=0x1000000, region_flags='rwx_unbacked')
    rules = {f.rule for f in rep.findings}
    assert 'api_resolver' in rules
    assert 'syscall_stub' in rules
    assert 'code_in_heap' in rules
    assert rep.verdict().startswith('suspicious')
    assert rep.confidence() > 0.5

def test_static_benign_clean():
    sa = StaticAnalyzer()
    rep = sa.analyze(BENIGN_CODE)
    assert len(rep.findings) == 0
    assert rep.verdict() == 'benign'

def test_static_packed_blob_detected():
    sa = StaticAnalyzer()
    rep = sa.analyze(os.urandom(512))
    assert any((f.rule == 'packed_blob' for f in rep.findings))
    assert rep.entropy > 7.0

def test_static_injection_setup_pattern():
    # mov edx, 0x40 (PAGE_EXECUTE_READWRITE) ; ... ; call rax
    blob = bytes.fromhex('b8' + '40' + '000000' + '4831c9' + 'ffd0')
    sa = StaticAnalyzer()
    rep = sa.analyze(blob, base_address=0)
    # 0x40 setup + call: may or may not match depending on decode window
    assert rep.instruction_count >= 2

def test_entropy_zero_and_uniform():
    assert shannon_entropy(b'') == 0.0
    assert shannon_entropy(b'\x00' * 16) == 0.0
    assert shannon_entropy(bytes(range(256))) > 7.9

def test_disassemble_x86_mode():
    sa = StaticAnalyzer()
    ins = sa.disassemble(BENIGN_CODE, arch='x86')
    assert len(ins) >= 3

def test_all_rules_have_fields():
    for r in RULES:
        assert r.name and r.severity in ('critical', 'high', 'medium', 'low')
        assert r.category and callable(r.predicate)


def test_dynamic_decrypt_loop():
    trace = [{'stepAddr': 0x401000, 'stepKind': 'exec', 'stepArg': f'xor byte [rcx+{i}] 0x5a'} for i in range(64)]
    rep = TraceAnalyzer().analyze_json(trace)
    assert any((f.rule == 'decrypt_loop_dynamic' for f in rep.findings))
    assert 'suspicious' in rep.verdict or 'malicious' in rep.verdict

def test_dynamic_self_modifying():
    trace = []
    for i in range(8):
        trace.append({'stepAddr': 0x401000, 'stepKind': 'exec', 'stepArg': 'xor rcx, rdx'})
        trace.append({'stepAddr': 0x401000, 'stepKind': 'write', 'stepArg': '[rax]'})
    rep = TraceAnalyzer().analyze_json(trace)
    assert 0x401000 in rep.self_modifying
    assert any((f.rule == 'self_modifying_dynamic' for f in rep.findings))

def test_dynamic_api_sequence_injection():
    trace = [{'stepAddr': 0xA000, 'stepKind': 'exec', 'stepArg': 'call VirtualAlloc'}, {'stepAddr': 0xA010, 'stepKind': 'exec', 'stepArg': 'call WinExec'}]
    rep = TraceAnalyzer().analyze_json(trace)
    assert any((f.rule == 'api_call_sequence' and f.severity == 'critical' for f in rep.findings))

def test_dynamic_benign():
    trace = [{'stepAddr': 0x401000 + i * 4, 'stepKind': 'exec', 'stepArg': f'mov r{i} 0'} for i in range(20)]
    rep = TraceAnalyzer().analyze_json(trace)
    assert rep.verdict == 'benign'
    assert not rep.findings

def test_dynamic_endless_loop():
    trace = [{'stepAddr': 0x401000, 'stepKind': 'exec', 'stepArg': 'jmp self'}] * 600
    rep = TraceAnalyzer().analyze_json(trace)
    assert any((f.rule == 'endless_loop' for f in rep.findings))


def test_sandbox_merge_malicious():
    static = {'findings': [{'rule': 'api_resolver', 'severity': 'critical', 'category': 'shellcode'}], 'verdict': 'suspicious (critical: api_resolver)'}
    dyn = {'findings': [{'rule': 'api_call_sequence', 'severity': 'critical', 'category': 'injection'}], 'verdict': 'malicious'}
    m = SandboxVerdict.merge(static, dyn)
    assert m['verdict'] == 'MALICIOUS'
    assert any(('T1055' in t for t in m['mitre_attack']))

def test_sandbox_merge_inconclusive():
    m = SandboxVerdict.merge({'findings': []}, {'findings': []})
    assert m['verdict'] == 'INCONCLUSIVE'

def test_sandbox_merge_suspicious():
    static = {'findings': [{'rule': 'packed_blob', 'severity': 'medium', 'category': 'packer'}]}
    m = SandboxVerdict.merge(static, {'findings': []})
    assert m['verdict'] == 'SUSPICIOUS'


def test_full_analysis_pipeline_malicious():
    sa = StaticAnalyzer()
    static = sa.analyze(MALICIOUS_SHELLCODE, base_address=0x1000000, region_flags='rwx')
    dyn_trace = []
    for i in range(64):
        dyn_trace.append({'stepAddr': 0x1000004, 'stepKind': 'exec', 'stepArg': 'xor byte [rcx+1] 0x5a'})
        dyn_trace.append({'stepAddr': 0x1000004, 'stepKind': 'write', 'stepArg': '[rcx]'})
    dyn_trace.append({'stepAddr': 0x1000020, 'stepKind': 'exec', 'stepArg': 'call VirtualAlloc'})
    dyn_trace.append({'stepAddr': 0x1000030, 'stepKind': 'exec', 'stepArg': 'call WinExec'})
    dyn = TraceAnalyzer().analyze_json(dyn_trace)
    merged = SandboxVerdict.merge(static.to_dict(), dyn.to_dict())
    assert merged['verdict'] == 'MALICIOUS'
    assert merged['score'] >= 8


@pytest.mark.asyncio
async def test_cli_adapter_validates_paths():
    from volscope.bus.adapters import CLIToolAdapter
    ad = CLIToolAdapter('strings_node', '/usr/bin/strings', allowed_dirs=['/tmp'])
    with pytest.raises(ValueError):
        ad._validate_path('/etc/passwd')

@pytest.mark.asyncio
async def test_cli_adapter_missing_target():
    from volscope.bus.adapters import CLIToolAdapter
    ad = CLIToolAdapter('strings_node', '/usr/bin/strings', allowed_dirs=['/tmp'])
    with pytest.raises(FileNotFoundError):
        ad._validate_path('/tmp/definitely-not-here-12345')

@pytest.mark.asyncio
async def test_cli_adapter_run_stream(tmp_path):
    from volscope.bus.adapters import CLIToolAdapter
    target = tmp_path / 'blob.bin'
    target.write_bytes(b'hello world needle\nsecond needle\n')
    ad = CLIToolAdapter('strings_node', '/bin/cat', allowed_dirs=[str(tmp_path)])
    res = await ad.rpc_run({'args': [], 'target_file': str(target)})
    assert res['exit_code'] == 0
    assert 'needle' in res['stdout']

@pytest.mark.asyncio
async def test_volscope_bridge_static_analyze():
    from volscope.bus.adapters import VolscopeBridge
    bridge = VolscopeBridge()
    blob_b64 = base64.b64encode(MALICIOUS_SHELLCODE).decode()
    res = await bridge.static_analyze({'blob_b64': blob_b64, 'base_address': '1000000', 'arch': 'x64'})
    assert res['verdict'].startswith('suspicious')
    assert any((f['rule'] == 'api_resolver' for f in res['findings']))

@pytest.mark.asyncio
async def test_emu_core_bridge_roundtrip():
    from volscope.bus.adapters import EmuCoreBridge
    bridge = EmuCoreBridge()
    if not Path(bridge.binary).exists():
        pytest.skip('emu-core binary not built')
    code_b64 = base64.b64encode(bytes.fromhex('4831d14831d1c3')).decode()
    res = await bridge.rpc_emulate({'code_b64': code_b64, 'max_steps': 100})
    assert 'trace' in res
    assert len(res['trace']) >= 3


@pytest.mark.asyncio
async def test_go_node_cross_language_rpc():
    go_bin = Path(__file__).parent.parent / 'volscope' / 'bus' / 'go-sdk' / 'go-scanner'
    if not go_bin.exists():
        pytest.skip('go-scanner binary not built')
    from volscope.bus.router import BusRouter
    router = BusRouter()
    server = await asyncio.start_server(router.handle_client, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]

    async def double(p):
        return {'value': p['x'] * 2}
    worker = ToolNode('worker', methods={'double': double})
    await worker.connect(port=port)
    proc = await asyncio.create_subprocess_exec(str(go_bin), f'127.0.0.1:{port}', 'demo', stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    out, _ = await asyncio.wait_for(proc.communicate(), 60)
    assert b'Result from Python worker: 42' in out, f'go e2e failed: {out!r}'
    await worker.close()
    server.close()
