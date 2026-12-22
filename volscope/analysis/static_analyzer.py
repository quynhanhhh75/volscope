"""Static analysis: capstone-based disassembly + malicious ASM pattern rules.

StaticAnalyzer disassembles a binary blob (shellcode, PE section, VAD dump)
with capstone and scores malicious behaviour from instruction patterns:

- api_resolver: FS:[0x30] PEB walk (shellcode resolving API by hash)
- xor_decrypt_loop: tight XOR/ROL/ADD loops over a buffer (decryptor stubs)
- process_injection: VirtualAlloc/VirtualProtect-style call setup with
  PAGE_EXECUTE_READWRITE (0x40) argument, write-then-exec pattern
- syscall_shellcode: direct syscall stubs with syscall numbers
- anti_analysis: CPUID/IN/RDTSC timing tricks, infinite loops
- code_in_heap: instruction sequence found in an RWX/unbacked region

Rules are (name, severity, category, predicate over DisassemblyReport).
The analyzer also records API import strings, control flow (jmp/call graph
edges), and entropy of the blob for packed-code detection.

Example:
    sa = StaticAnalyzer()
    report = sa.analyze(shellcode_bytes, base_address=0x1000000)
    print(report.to_dict())
"""
from __future__ import annotations
import logging
import math
import re
from dataclasses import dataclass, field
from typing import Callable
logger = logging.getLogger('volscope.analysis.static')

try:
    import capstone
    _HAVE_CAPSTONE = True
except ImportError:  # pragma: no cover
    _HAVE_CAPSTONE = False
    logger.warning('capstone not installed - disassembly disabled, pattern fallback only')

@dataclass
class DisasmInstruction:
    address: int
    size: int
    mnemonic: str
    op_str: str
    bytes_hex: str

    def to_dict(self) -> dict:
        return {'address': hex(self.address), 'size': self.size, 'mnemonic': self.mnemonic, 'op_str': self.op_str, 'bytes': self.bytes_hex}

@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    description: str
    address: int = 0
    evidence: str = ''

    def to_dict(self) -> dict:
        return {'rule': self.rule, 'severity': self.severity, 'category': self.category, 'description': self.description, 'address': hex(self.address), 'evidence': self.evidence[:200]}

@dataclass
class DisassemblyReport:
    arch: str = 'x64'
    base_address: int = 0
    size: int = 0
    entropy: float = 0.0
    instruction_count: int = 0
    mnemonics: dict[str, int] = field(default_factory=dict)
    calls: list[int] = field(default_factory=list)
    jumps: list[int] = field(default_factory=list)
    api_strings: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    instructions: list[DisasmInstruction] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {'arch': self.arch, 'base_address': hex(self.base_address), 'size': self.size, 'entropy': round(self.entropy, 3), 'instruction_count': self.instruction_count, 'mnemonic_hist': dict(sorted(self.mnemonics.items(), key=lambda kv: -kv[1])[:20]), 'calls': [hex(a) for a in self.calls[:50]], 'jumps_count': len(self.jumps), 'api_strings': self.api_strings[:30], 'findings': [f.to_dict() for f in self.findings], 'verdict': self.verdict(), 'confidence': self.confidence()}

    def verdict(self) -> str:
        if not self.findings:
            return 'benign'
        worst = max(self.findings, key=lambda f: {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'info': 0}.get(f.severity, 0))
        return f'suspicious ({worst.severity}: {worst.rule})' if worst.severity in ('critical', 'high') else 'suspicious'

    def confidence(self) -> float:
        w = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'info': 0}
        score = sum((w.get(f.severity, 0) for f in self.findings))
        return min(1.0, score / 8.0)

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return ent

class StaticAnalyzer:
    """Disassemble + rule-based malicious ASM detection."""

    def __init__(self, arch: str='x64'):
        self.arch = arch

    def _md(self, arch: str):
        import capstone
        if arch in ('x64', 'x86_64', 'amd64'):
            return capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        if arch in ('x86', 'i386'):
            return capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        if arch in ('arm64', 'aarch64'):
            return capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        if arch in ('arm', 'arm32'):
            return capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        raise ValueError(f'unsupported arch: {arch}')

    def disassemble(self, blob: bytes, base_address: int=0, arch: str='x64', count: int=2000) -> list[DisasmInstruction]:
        if not _HAVE_CAPSTONE or not blob:
            return []
        md = self._md(arch)
        out: list[DisasmInstruction] = []
        for insn in md.disasm(blob, base_address):
            out.append(DisasmInstruction(address=insn.address, size=insn.size, mnemonic=insn.mnemonic, op_str=insn.op_str, bytes_hex=insn.bytes.hex()))
            if len(out) >= count:
                break
        return out

    def analyze(self, blob: bytes, base_address: int=0, arch: str='x64', region_flags: str='') -> DisassemblyReport:
        report = DisassemblyReport(arch=arch, base_address=base_address, size=len(blob), entropy=shannon_entropy(blob))
        insns = self.disassemble(blob, base_address=base_address, arch=arch)
        report.instructions = insns
        report.instruction_count = len(insns)
        report.api_strings = self._api_strings(blob)
        for ins in insns:
            m = ins.mnemonic
            report.mnemonics[m] = report.mnemonics.get(m, 0) + 1
            if m in ('call', 'syscall'):
                report.calls.append(ins.address)
            if m.startswith('j'):
                report.jumps.append(ins.address)
        ctx = _RuleContext(report=report, insns=insns, blob=blob, region_flags=region_flags)
        for rule in RULES:
            try:
                findings = rule.predicate(ctx)
                report.findings.extend(findings)
            except Exception:
                logger.exception(f'rule {rule.name} failed')
        return report

    @staticmethod
    def _api_strings(blob: bytes) -> list[str]:
        pat = re.compile(rb'[A-Za-z][A-Za-z0-9_@]{5,31}')
        hits = []
        for m in pat.finditer(blob):
            s = m.group().decode('ascii', errors='ignore')
            if any((k in s.lower() for k in ('virtual', 'load', 'proc', 'write', 'alloc', 'protect', 'create', 'thread', 'crypt', 'winexec', 'shellcode', 'url', 'http', 'internet', 'winsock', 'ws2', 'regkey', 'regset', 'createprocess', 'winhttp'))):
                hits.append(s)
        return sorted(set(hits))

@dataclass
class _RuleContext:
    report: DisassemblyReport
    insns: list[DisasmInstruction]
    blob: bytes
    region_flags: str

    def text(self, i: int) -> str:
        return f'{self.insns[i].mnemonic} {self.insns[i].op_str}'.strip()

    def mnemonic(self, i: int) -> str:
        return self.insns[i].mnemonic

    def op(self, i: int) -> str:
        return self.insns[i].op_str

@dataclass
class Rule:
    name: str
    severity: str
    category: str
    description: str
    predicate: Callable[[_RuleContext], list[Finding]]

def _finding(rule: Rule, ctx: _RuleContext, idx: int, evidence: str) -> Finding:
    addr = ctx.insns[idx].address if ctx.insns else ctx.report.base_address
    return Finding(rule=rule.name, severity=rule.severity, category=rule.category, description=rule.description, address=addr, evidence=evidence)

# ---------------- malicious ASM rules ----------------

def _r_api_resolver(ctx: _RuleContext) -> list[Finding]:
    """FS:[0x30] / GS:[0x60] PEB walk + hash loop: classic shellcode API resolver."""
    out = []
    for i in range(len(ctx.insns)):
        t = ctx.text(i)
        if ('fs:' in t or 'gs:' in t) and ('0x30' in t or '0x60' in t):
            out.append(_finding(RULES_BY_NAME['api_resolver'], ctx, i, t))
            break
    if out:
        # hash-loop companion: xor + rol/add + cmp in a tight window
        window = ' '.join((ctx.mnemonic(i) for i in range(len(ctx.insns))))
        if re.search(r'(xor.*rol|xor.*add|rol.*xor)', window):
            out.append(Finding(rule='api_resolver', severity='critical', category='shellcode', description='PEB walk with hash rotation loop: shellcode API resolver (Metasploit/Cobalt pattern)', address=ctx.report.base_address, evidence='hash loop'))
    return out[:2]

def _r_xor_decrypt_loop(ctx: _RuleContext) -> list[Finding]:
    """Tight loop: xor/rol/add byte [reg], imm + jump back: decryptor stub."""
    out = []
    for i in range(len(ctx.insns)):
        m = ctx.mnemonic(i)
        if m in ('xor', 'rol', 'ror', 'add', 'sub') and i + 1 < len(ctx.insns):
            nxt = ctx.mnemonic(i + 1)
            if nxt in ('xor', 'rol', 'ror') and ('[' in ctx.op(i) or '[' in ctx.op(i + 1)):
                # look for a backward jump within the next 6 instructions
                for j in range(i + 2, min(i + 8, len(ctx.insns))):
                    if ctx.mnemonic(j).startswith('j') and '0x' in ctx.op(j):
                        try:
                            target = int(ctx.op(j).split()[-1], 16)
                        except ValueError:
                            continue
                        if target < ctx.insns[i].address:
                            out.append(Finding(rule='xor_decrypt_loop', severity='high', category='crypto', description='Byte-wise XOR/ROL decrypt loop (packer stub / string decryptor)', address=ctx.insns[i].address, evidence=ctx.text(i) + ' ; ' + ctx.text(j)))
                            break
                if out:
                    break
    return out[:1]

def _r_syscall_stub(ctx: _RuleContext) -> list[Finding]:
    """mov eax, NNN ; syscall / int 0x2e: direct syscall (AV/EDR evasion)."""
    out = []
    for i in range(len(ctx.insns) - 1):
        if ctx.mnemonic(i) in ('mov', 'xor') and 'eax' in ctx.op(i) and ctx.mnemonic(i + 1) in ('syscall',):
            out.append(Finding(rule='syscall_stub', severity='high', category='evasion', description='Direct syscall stub (hooking bypass / Heaven\'s Gate pattern)', address=ctx.insns[i].address, evidence=ctx.text(i) + ' ; syscall'))
            break
        if ctx.mnemonic(i) == 'int' and '0x2e' in ctx.op(i):
            out.append(Finding(rule='syscall_stub', severity='medium', category='evasion', description='int 0x2e legacy syscall gate', address=ctx.insns[i].address, evidence=ctx.text(i)))
            break
    return out

def _r_injection_setup(ctx: _RuleContext) -> list[Finding]:
    """VirtualAlloc(0x40 RWX) / VirtualProtect(0x40) then write + jump/call."""
    out = []
    for i in range(len(ctx.insns)):
        if ctx.mnemonic(i) in ('mov', 'xor') and ctx.op(i).endswith('0x40'):
            reg = ctx.op(i).split(',')[0].strip().lower()
            for j in range(i + 1, min(i + 12, len(ctx.insns))):
                if ctx.mnemonic(j) == 'call' and reg and reg in ctx.op(j).lower():
                    out.append(Finding(rule='injection_setup', severity='critical', category='injection', description='PAGE_EXECUTE_READWRITE (0x40) argument prepared for VirtualAlloc/VirtualProtect: process injection setup', address=ctx.insns[i].address, evidence=f'{ctx.text(i)} ... {ctx.text(j)}'))
                    return out[:1]
    # write-then-exec: mov [reg], reg near a jmp/call reg
    for i in range(len(ctx.insns) - 1):
        if ctx.mnemonic(i) == 'mov' and ctx.op(i).startswith('[') and ctx.mnemonic(i + 1) in ('jmp', 'call') and '[' in ctx.op(i):
            reg = ctx.op(i).split(']')[0].strip('[')
            if reg and reg in ctx.op(i + 1):
                out.append(Finding(rule='injection_setup', severity='high', category='injection', description='Write into memory then jump into it: self-injection shellcode tail', address=ctx.insns[i].address, evidence=ctx.text(i) + ' ; ' + ctx.text(i + 1)))
                return out[:1]
    return out[:1]

def _r_anti_analysis(ctx: _RuleContext) -> list[Finding]:
    """cpuid / rdtsc / int 3 / infinite jmp-self: anti-analysis tricks."""
    out = []
    seen = set()
    for i in range(len(ctx.insns)):
        m = ctx.mnemonic(i)
        if m in ('cpuid', 'rdtsc') and m not in seen:
            seen.add(m)
            out.append(Finding(rule='anti_analysis', severity='medium', category='evasion', description=f'{m} timing/fingerprint check (sandbox detection)', address=ctx.insns[i].address, evidence=ctx.text(i)))
        if m == 'jmp' and ctx.op(i).lstrip().startswith('0x') and ctx.insns[i].address == int(ctx.op(i), 16):
            out.append(Finding(rule='anti_analysis', severity='low', category='evasion', description='jmp-to-self infinite loop (anti-dump trick)', address=ctx.insns[i].address, evidence=ctx.text(i)))
    return out[:3]

def _r_code_in_heap(ctx: _RuleContext) -> list[Finding]:
    """Blob is executable instructions inside an RWX/unbacked region."""
    if ctx.region_flags and any((k in ctx.region_flags.lower() for k in ('rwx', 'unbacked', 'page_execute_readwrite'))):
        return [Finding(rule='code_in_heap', severity='high', category='injection', description='Executable instructions resident in RWX/unbacked region', address=ctx.report.base_address, evidence=f'region_flags={ctx.region_flags}')]
    return []

def _r_c2_network(ctx: _RuleContext) -> list[Finding]:
    """API string hints: WinExec/URLDownloadToFile/socket setup nearby."""
    apis = [s.lower() for s in ctx.report.api_strings]
    hits = [a for a in apis if any((k in a for k in ('winexec', 'urldownload', 'internetopen', 'winhttp', 'wsastartup', 'connect')))]
    if hits:
        return [Finding(rule='c2_network_setup', severity='medium', category='network', description='Execution/download/network API strings present in blob', address=ctx.report.base_address, evidence=', '.join(hits[:5]))]
    return []

def _r_packed_entropy(ctx: _RuleContext) -> list[Finding]:
    """High entropy + few decoded instructions: packed/compressed payload."""
    if ctx.report.entropy > 7.0 and ctx.report.instruction_count < max(8, len(ctx.blob) // 32):
        return [Finding(rule='packed_blob', severity='medium', category='packer', description=f'entropy={ctx.report.entropy:.2f} with little decodable code: packed/encrypted payload', address=ctx.report.base_address, evidence='entropy')]
    return []

def _r_position_independent(ctx: _RuleContext) -> list[Finding]:
    """call/pop pattern: shellcode getting its own address."""
    for i in range(len(ctx.insns) - 1):
        if ctx.mnemonic(i) == 'call' and '+' in ctx.op(i) and ctx.mnemonic(i + 1) == 'pop':
            return [Finding(rule='position_independent', severity='medium', category='shellcode', description='call $+5 / pop (getpc): position-independent shellcode', address=ctx.insns[i].address, evidence=ctx.text(i) + ' ; ' + ctx.text(i + 1))]
    return []

RULES: list[Rule] = [Rule('api_resolver', 'critical', 'shellcode', 'PEB walk API resolver', _r_api_resolver), Rule('xor_decrypt_loop', 'high', 'crypto', 'XOR/ROL decryptor loop', _r_xor_decrypt_loop), Rule('syscall_stub', 'high', 'evasion', 'direct syscall stub', _r_syscall_stub), Rule('injection_setup', 'critical', 'injection', 'VirtualAlloc RWX injection', _r_injection_setup), Rule('anti_analysis', 'medium', 'evasion', 'cpuid/rdtsc anti-analysis', _r_anti_analysis), Rule('code_in_heap', 'high', 'injection', 'code in RWX region', _r_code_in_heap), Rule('c2_network_setup', 'medium', 'network', 'C2/download API strings', _r_c2_network), Rule('packed_blob', 'medium', 'packer', 'high-entropy packed blob', _r_packed_entropy), Rule('position_independent', 'medium', 'shellcode', 'call/pop getpc shellcode', _r_position_independent)]
RULES_BY_NAME = {r.name: r for r in RULES}
__all__ = ['StaticAnalyzer', 'DisassemblyReport', 'Finding', 'DisasmInstruction', 'shannon_entropy', 'RULES']
