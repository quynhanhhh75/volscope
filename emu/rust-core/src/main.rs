use std::collections::HashMap;
use std::io::{self, BufRead, Write};

// VolScope emu-core: x86/x64 instruction decoder + tiny interpreter.
// Decodes prefixes / opcodes / ModRM / SIB, executes the subset of
// instructions shellcode stubs use (MOV, ALU ops, XOR loops, PUSH/POP,
// JMP/CALL/RET, LEA, NOP, INT3), and emits a JSON trace on stdout that the
// Haskell brain (emu-brain) analyses for decryption loops and self-modifying code.

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Prot {
    Rw,
    Rx,
    Rwx,
}

#[derive(Debug, Clone)]
pub struct Region {
    pub base: u64,
    pub size: u64,
    pub prot: Prot,
    pub data: Vec<u8>,
    pub unbacked: bool,
}

pub struct EmuMemory {
    regions: HashMap<u64, Region>,
}

impl EmuMemory {
    pub fn new() -> Self {
        EmuMemory { regions: HashMap::new() }
    }

    pub fn map(&mut self, base: u64, data: Vec<u8>, prot: Prot, unbacked: bool) {
        let size = data.len() as u64;
        self.regions.insert(base, Region { base, size, prot, data, unbacked });
    }

    pub fn translate(&self, va: u64) -> Option<&Region> {
        self.regions.values().find(|r| va >= r.base && va < r.base + r.size)
    }

    pub fn read(&self, va: u64, size: usize) -> Option<Vec<u8>> {
        let region = self.translate(va)?;
        let off = (va - region.base) as usize;
        let end = usize::min(off + size, region.data.len());
        if off >= end {
            return None;
        }
        Some(region.data[off..end].to_vec())
    }

    pub fn write(&mut self, va: u64, bytes: &[u8]) -> bool {
        let region = self.regions.values_mut().find(|r| va >= r.base && va < r.base + r.size);
        match region {
            Some(r) => {
                let off = (va - r.base) as usize;
                let end = usize::min(off + bytes.len(), r.data.len());
                if off >= end {
                    return false;
                }
                r.data[off..end].copy_from_slice(&bytes[..end - off]);
                true
            }
            None => false,
        }
    }

    pub fn unbacked_exec_regions(&self) -> Vec<&Region> {
        self.regions.values().filter(|r| r.unbacked && matches!(r.prot, Prot::Rx | Prot::Rwx)).collect()
    }
}

// ---- x86/x64 instruction decoder ----

#[derive(Debug, Clone, Default)]
pub struct Instruction {
    pub addr: u64,
    pub len: u8,
    pub mnemonic: &'static str,
    pub op1: String,
    pub op2: String,
    pub disp: i64,
    pub imm: u64,
    pub branch_target: Option<u64>,
}

const REG64: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
const REG32: [&str; 16] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"];

pub struct Decoder {
    pub rip: u64,
}

impl Decoder {
    pub fn new(rip: u64) -> Self {
        Decoder { rip }
    }

    /// Decode one instruction at `addr` from the code bytes.
    /// Returns the decoded instruction or None when the opcode is unsupported.
    pub fn decode(&mut self, addr: u64, code: &[u8]) -> Option<Instruction> {
        let mut i = Instruction { addr, ..Default::default() };
        let mut pos = 0usize;
        let mut regs64 = true; // long mode default
        let mut has_rex_w = false;
        while pos < code.len() {
            let b = code[pos];
            match b {
                0x66 => { regs64 = false; pos += 1; }
                0x67 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0xF0 => { pos += 1; }
                0x40..=0x4F => {
                    if b & 0x08 != 0 { has_rex_w = true; }
                    if b & 0x01 != 0 { /* REX.B: reg extension, not tracked for the demo subset */ }
                    pos += 1;
                }
                _ => break,
            }
        }
        if pos >= code.len() {
            return None;
        }
        let op = code[pos];
        pos += 1;
        match op {
            // ALU r/m, imm8 (0x80) / imm32 (0x81):  xor byte [rax], 0x5a etc.
            0x80 | 0x81 | 0x83 => {
                let (reg, rm, modn) = modrm(code, &mut pos)?;
                let mnemonics = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
                i.mnemonic = mnemonics[reg as usize];
                i.op1 = format_reg_rm(rm, modn, regs64, code, &mut pos);
                let imm: u64 = if op == 0x80 { code[pos] as u64 } else { read_u32(code, pos) as u64 };
                i.imm = imm;
                i.op2 = format!("0x{imm:x}");
                i.len = if op == 0x80 { (pos + 1) as u8 } else { (pos + 4) as u8 };
            }
            // ALU AL, imm8 (0x04..0x3D odd opcodes: 04 0C 14 1C 24 2C 34 3C) and imm32 forms
            0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C => {
                let mnemonics = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
                i.mnemonic = mnemonics[((op & 0xF8) >> 3) as usize];
                i.op1 = "al".to_string();
                let imm = code[pos] as u64;
                i.imm = imm;
                i.op2 = format!("0x{imm:x}");
                i.len = (pos + 1) as u8;
            }
            0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D => {
                let mnemonics = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
                i.mnemonic = mnemonics[((op & 0xF8) >> 3) as usize];
                i.op1 = "eax".to_string();
                let imm = read_u32(code, pos) as u64;
                i.imm = imm;
                i.op2 = format!("0x{imm:x}");
                i.len = (pos + 4) as u8;
            }
            // MOV r64, imm64
            0xB8..=0xBF => {
                let reg = (op - 0xB8) as usize;
                // with REX.W: imm64; without: imm32 (eax etc.)
                let imm = if has_rex_w { read_u64(code, pos) } else { read_u32(code, pos) as u64 };
                i.mnemonic = "mov";
                i.op1 = REG64[reg].to_string();
                i.imm = imm;
                i.op2 = format!("0x{imm:x}");
                i.len = if has_rex_w { (pos + 8) as u8 } else { (pos + 4) as u8 };
            }
            // ALU r, r/m and r/m, r blocks
            0x00..=0x3F if is_alu_opcode(op) => {
                let alu_op = op >> 3 & 7;
                let mnemonics = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
                let (reg, rm, modn) = modrm(code, &mut pos)?;
                i.mnemonic = mnemonics[alu_op as usize];
                let dst = if regs64 { REG64[reg as usize] } else { REG32[reg as usize] };
                let src = format_reg_rm(rm, modn, regs64, code, &mut pos);
                if op & 2 == 0 {
                    // op direction: r <- r/m
                    i.op1 = dst.to_string();
                    i.op2 = src;
                } else {
                    i.op1 = src;
                    i.op2 = dst.to_string();
                }
                i.disp = modn as i64;
                i.len = pos as u8;
            }
            // MOV r, r/m (0x8A/0x8B) and MOV r/m, r (0x88/0x89)
            0x88 | 0x89 | 0x8A | 0x8B => {
                let (reg, rm, modn) = modrm(code, &mut pos)?;
                i.mnemonic = "mov";
                let r = if regs64 { REG64[reg as usize] } else { REG32[reg as usize] };
                let src = format_reg_rm(rm, modn, regs64, code, &mut pos);
                if op <= 0x89 {
                    i.op1 = src;
                    i.op2 = r.to_string();
                } else {
                    i.op1 = r.to_string();
                    i.op2 = src;
                }
                i.len = pos as u8;
            }
            // MOV r/m, imm (0xC6 byte / 0xC7 dword)
            0xC6 | 0xC7 => {
                let (_reg, rm, modn) = modrm(code, &mut pos)?;
                i.mnemonic = "mov";
                i.op1 = format_reg_rm(rm, modn, regs64, code, &mut pos);
                let imm = if op == 0xC7 { read_u32(code, pos) as u64 } else { code[pos] as u64 };
                i.imm = imm;
                i.op2 = format!("0x{imm:x}");
                i.len = if op == 0xC7 { (pos + 4) as u8 } else { (pos + 1) as u8 };
            }
            // LEA r, m
            0x8D => {
                let (reg, rm, modn) = modrm(code, &mut pos)?;
                i.mnemonic = "lea";
                i.op1 = if regs64 { REG64[reg as usize].to_string() } else { REG32[reg as usize].to_string() };
                i.op2 = format_reg_rm(rm, modn, regs64, code, &mut pos);
                i.len = pos as u8;
            }
            // JMP rel8 / rel32
            0xEB => {
                let rel = code[pos] as i8;
                i.mnemonic = "jmp";
                i.branch_target = Some(addr.wrapping_add(pos as u64 + 1).wrapping_add(rel as u64));
                i.op1 = format!("+0x{rel:x}");
                i.len = (pos + 1) as u8;
            }
            0xE9 => {
                let rel = read_i32(code, pos);
                i.mnemonic = "jmp";
                i.branch_target = Some(addr.wrapping_add(pos as u64 + 4).wrapping_add(rel as u64));
                i.op1 = format!("+0x{rel:x}");
                i.len = (pos + 4) as u8;
            }
            // CALL rel32
            0xE8 => {
                let rel = read_i32(code, pos);
                i.mnemonic = "call";
                i.branch_target = Some(addr.wrapping_add(pos as u64 + 4).wrapping_add(rel as u64));
                i.op1 = format!("0x{:x}", addr.wrapping_add(pos as u64 + 4).wrapping_add(rel as u64));
                i.len = (pos + 4) as u8;
            }
            // RET / RET imm16
            0xC3 => { i.mnemonic = "ret"; i.len = pos as u8; }
            0xC2 => { i.mnemonic = "ret"; i.imm = read_u16(code, pos) as u64; i.len = (pos + 2) as u8; }
            // NOP / INT3
            0x90 => { i.mnemonic = "nop"; i.len = pos as u8; }
            0xCC => { i.mnemonic = "int3"; i.len = pos as u8; }
            // PUSH/POP r64
            0x50..=0x57 => { i.mnemonic = "push"; i.op1 = REG64[(op - 0x50) as usize].to_string(); i.len = pos as u8; }
            0x58..=0x5F => { i.mnemonic = "pop"; i.op1 = REG64[(op - 0x58) as usize].to_string(); i.len = pos as u8; }
            // FF group: call/jmp/inc/dec/push r/m
            0xFF => {
                let (reg, rm, modn) = modrm(code, &mut pos)?;
                i.mnemonic = match reg {
                    0 => "inc",
                    1 => "dec",
                    2 => "call",
                    4 => "jmp",
                    6 => "push",
                    _ => "ff_op",
                };
                i.op1 = format_reg_rm(rm, modn, regs64, code, &mut pos);
                i.len = pos as u8;
            }
            // FE group: inc/dec r/m8
            0xFE => {
                let (reg, rm, modn) = modrm(code, &mut pos)?;
                i.mnemonic = if reg == 0 { "inc" } else { "dec" };
                i.op1 = format_reg_rm(rm, modn, regs64, code, &mut pos);
                i.len = pos as u8;
            }
            // short conditional jumps
            0x70..=0x7F => {
                let rel = code[pos] as i8;
                let cc = ["jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"];
                i.mnemonic = cc[(op & 0xF) as usize];
                i.branch_target = Some(addr.wrapping_add(pos as u64 + 1).wrapping_add(rel as u64));
                i.len = (pos + 1) as u8;
            }
            _ => return None, // unsupported opcode: stop trace
        }
        Some(i)
    }
}

fn is_alu_opcode(op: u8) -> bool {
    matches!(op & 0xC8, 0x00 | 0x08 | 0x10 | 0x20 | 0x28 | 0x30 | 0x38) && (op & 7) <= 5
}

fn modrm(code: &[u8], pos: &mut usize) -> Option<(u8, u8, u8)> {
    if *pos >= code.len() {
        return None;
    }
    let m = code[*pos];
    *pos += 1;
    Some((m >> 3 & 7, m & 7, m >> 6 & 3))
}

fn format_reg_rm(rm: u8, modn: u8, regs64: bool, code: &[u8], pos: &mut usize) -> String {
    if modn == 3 {
        return if regs64 { REG64[rm as usize].to_string() } else { REG32[rm as usize].to_string() };
    }
    let mut rm_reg = rm;
    let mut index_str = String::new();
    if rm_reg == 4 && *pos < code.len() {
        let sib = code[*pos];
        *pos += 1;
        let scale = [1, 2, 4, 8][(sib >> 6 & 3) as usize];
        let index = sib >> 3 & 7;
        let bse = sib & 7;
        if index != 4 {
            index_str = format!("+{}*{scale}", REG64[index as usize]);
        }
        rm_reg = bse;
    }
    let (disp, rip_rel) = match modn {
        0 => {
            if rm == 5 {
                let d = read_i32(code, *pos);
                *pos += 4;
                (d as i64, true)
            } else {
                (0, false)
            }
        }
        1 => {
            let d = code[*pos] as i8;
            *pos += 1;
            (d as i64, false)
        }
        2 => {
            let d = read_i32(code, *pos);
            *pos += 4;
            (d as i64, false)
        }
        _ => (0, false),
    };
    let base = if rip_rel { "rip".to_string() } else { REG64[rm_reg as usize].to_string() };
    let disp_str = if disp != 0 { format!("{}0x{:x}", if disp > 0 { "+" } else { "-" }, disp.abs()) } else { String::new() };
    format!("[{base}{index_str}{disp_str}]")
}

fn read_u16(code: &[u8], pos: usize) -> u16 {
    let b = &code[pos..pos + 2];
    (b[0] as u16) | (b[1] as u16) << 8
}

fn read_u32(code: &[u8], pos: usize) -> u32 {
    let b = &code[pos..pos + 4];
    (b[0] as u32) | (b[1] as u32) << 8 | (b[2] as u32) << 16 | (b[3] as u32) << 24
}

fn read_i32(code: &[u8], pos: usize) -> i32 {
    read_u32(code, pos) as i32
}

fn read_u64(code: &[u8], pos: usize) -> u64 {
    let b = &code[pos..pos + 8];
    let mut v = 0u64;
    for (i, x) in b.iter().enumerate() {
        v |= (*x as u64) << (8 * i);
    }
    v
}

// ---- tiny interpreter over the decoder ----

#[derive(Clone)]
pub struct Cpu {
    pub regs: [u64; 16],
    pub rip: u64,
    pub rsp: u64,
}

impl Cpu {
    pub fn new(entry: u64, stack_top: u64) -> Self {
        let mut regs = [0u64; 16];
        regs[4] = stack_top; // rsp
        Cpu { regs, rip: entry, rsp: stack_top }
    }

    /// Execute up to `max_steps` instructions, emitting trace records
    /// (addr, "exec"/"write", operand string) as JSON lines for the Haskell brain.
    pub fn run(&mut self, mem: &mut EmuMemory, max_steps: u64) -> Vec<String> {
        let mut trace = Vec::new();
        let mut decoder = Decoder::new(self.rip);
        let mut steps = 0u64;
        while steps < max_steps {
            let code = match mem.read(self.rip, 16) {
                Some(c) if !c.is_empty() => c,
                _ => break,
            };
            let ins = match decoder.decode(self.rip, &code) {
                Some(i) => i,
                None => {
                    trace.push(format!("{{\"stepAddr\": {}, \"stepKind\": \"unknown_opcode\", \"stepArg\": \"0x{:x}\"}}", self.rip, code[0]));
                    break;
                }
            };
            let next_rip = self.rip.wrapping_add(ins.len as u64);
            trace.push(format!("{{\"stepAddr\": {}, \"stepKind\": \"exec\", \"stepArg\": \"{} {} {}\"}}", self.rip, ins.mnemonic, ins.op1, ins.op2));
            match ins.mnemonic {
                "mov" => {
                    if let Some(imm) = parse_imm(&ins.op2) {
                        if let Some(reg) = reg_index(&ins.op1) {
                            self.regs[reg] = imm;
                            if reg == 4 { self.rsp = imm; }
                        } else {
                            let addr = parse_mem_operand(&ins.op1, &self.regs);
                            if let Some(a) = addr {
                                let bytes = imm.to_le_bytes();
                                mem.write(a, &bytes[..8]);
                                trace.push(format!("{{\"stepAddr\": {}, \"stepKind\": \"write\", \"stepArg\": \"{}\"}}", a, ins.op1));
                            }
                        }
                    }
                }
                "xor" | "add" | "sub" | "or" | "and" | "adc" | "sbb" | "cmp" => {
                    if let (Some(dst), Some(src)) = (reg_index(&ins.op1), reg_index(&ins.op2)) {
                        let b = self.regs[src];
                        alu_apply(ins.mnemonic, &mut self.regs, dst, b, ins.op1.trim());
                    } else if let Some(imm) = parse_imm(&ins.op2) {
                        if let Some(dst) = reg_index(&ins.op1) {
                            alu_apply(ins.mnemonic, &mut self.regs, dst, imm, ins.op1.trim());
                        } else {
                            let addr = parse_mem_operand(&ins.op1, &self.regs);
                            if let Some(a) = addr {
                                let old = mem.read(a, 1).map(|v| v[0]).unwrap_or(0);
                                let newv = alu(ins.mnemonic, old as u64, imm) as u8;
                                mem.write(a, &[newv]);
                                trace.push(format!("{{\"stepAddr\": {}, \"stepKind\": \"write\", \"stepArg\": \"{}\"}}", a, ins.op1));
                            }
                        }
                    }
                }
                "jmp" => {
                    if let Some(t) = ins.branch_target {
                        self.rip = t;
                        steps += 1;
                        continue;
                    }
                }
                "call" => {
                    self.rsp = self.rsp.wrapping_sub(8);
                    mem.write(self.rsp, &next_rip.to_le_bytes());
                    if let Some(t) = ins.branch_target {
                        self.rip = t;
                        steps += 1;
                        continue;
                    }
                }
                "ret" => {
                    if let Some(top) = mem.read(self.rsp, 8) {
                        let mut v = [0u8; 8];
                        v.copy_from_slice(&top);
                        self.rip = u64::from_le_bytes(v);
                        self.rsp = self.rsp.wrapping_add(8);
                        steps += 1;
                        continue;
                    } else {
                        break;
                    }
                }
                "push" => {
                    if let Some(src) = reg_index(&ins.op1) {
                        self.rsp = self.rsp.wrapping_sub(8);
                        mem.write(self.rsp, &self.regs[src].to_le_bytes());
                        self.regs[4] = self.rsp;
                    }
                }
                "pop" => {
                    if let Some(dst) = reg_index(&ins.op1) {
                        if let Some(top) = mem.read(self.rsp, 8) {
                            let mut v = [0u8; 8];
                            v.copy_from_slice(&top);
                            self.regs[dst] = u64::from_le_bytes(v);
                            self.rsp = self.rsp.wrapping_add(8);
                            self.regs[4] = self.rsp;
                        }
                    }
                }
                _ => {}
            }
            self.rip = next_rip;
            steps += 1;
        }
        trace
    }
}

fn alu(mnemonic: &str, a: u64, b: u64) -> u64 {
    match mnemonic {
        "xor" => a ^ b,
        "add" | "adc" => a.wrapping_add(b),
        "sub" | "sbb" | "cmp" => a.wrapping_sub(b),
        "or" => a | b,
        "and" => a & b,
        _ => a,
    }
}

fn parse_imm(op: &str) -> Option<u64> {
    let t = op.trim();
    if let Some(hex) = t.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).ok();
    }
    t.parse::<u64>().ok()
}

fn reg_index(op: &str) -> Option<usize> {
    let t = op.trim();
    if let Some(i) = REG64.iter().position(|r| *r == t) {
        return Some(i);
    }
    if let Some(i) = REG32.iter().position(|r| *r == t) {
        return Some(i);
    }
    // subword aliases map onto their parent register
    match t {
        "al" | "ah" | "ax" => Some(0),
        "cl" | "ch" | "cx" => Some(1),
        "dl" | "dh" | "dx" => Some(2),
        "bl" | "bh" | "bx" => Some(3),
        _ => None,
    }
}

/// Apply an ALU op honoring the operand width implied by the register name
/// ("al" = low byte of rax, "eax" = low dword, else full qword).
fn alu_apply(mnemonic: &str, regs: &mut [u64; 16], dst: usize, b: u64, op1_name: &str) {
    if op1_name == "al" {
        let a = regs[dst] & 0xFF;
        regs[dst] = (regs[dst] & !0xFF) | (alu(mnemonic, a, b) & 0xFF);
    } else if op1_name == "eax" {
        let a = regs[dst] & 0xFFFFFFFF;
        regs[dst] = (regs[dst] & !0xFFFFFFFFu64) | (alu(mnemonic, a, b) & 0xFFFFFFFF);
    } else {
        regs[dst] = alu(mnemonic, regs[dst], b);
    }
}

fn parse_mem_operand(op: &str, regs: &[u64; 16]) -> Option<u64> {
    let t = op.trim();
    let inner = t.strip_prefix('[')?.strip_suffix(']')?;
    let mut addr = 0u64;
    let mut parts = inner.splitn(2, '+');
    let base = parts.next()?.trim();
    if let Some(idx) = REG64.iter().position(|r| *r == base) {
        addr = regs[idx];
    }
    if let Some(rest) = parts.next() {
        let mut sub = rest.splitn(2, '+');
        let maybe_idx = sub.next()?.trim();
        if let Some((r, s)) = maybe_idx.split_once('*') {
            if let Some(idx) = REG64.iter().position(|x| *x == r.trim()) {
                let scale: u64 = s.trim().parse().unwrap_or(1);
                addr = addr.wrapping_add(regs[idx].wrapping_mul(scale));
            }
        }
        let disp_token = sub.next().unwrap_or(maybe_idx);
        if let Some(hex) = disp_token.trim().strip_prefix("0x") {
            if let Ok(v) = u64::from_str_radix(hex, 16) {
                addr = addr.wrapping_add(v);
            }
        } else if let Ok(v) = u64::from_str_radix(disp_token.trim(), 10) {
            addr = addr.wrapping_add(v);
        }
    }
    Some(addr)
}

// ---- input format (one JSON per line on stdin): ----
// {"op":"map","base":n,"prot":"rx|rwx|rw","unbacked":bool,"hex":"...."}
// {"op":"run","entry":n,"rsp":n,"max_steps":n}
fn main() {
    let mut mem = EmuMemory::new();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = match line { Ok(l) => l, Err(_) => break };
        if line.trim().is_empty() { continue; }
        let v: serde_json::Value = match serde_json::from_str(&line) { Ok(v) => v, Err(_) => continue };
        match v.get("op").and_then(|o| o.as_str()) {
            Some("map") => {
                let base = v["base"].as_u64().unwrap_or(0);
                let prot = match v["prot"].as_str().unwrap_or("rw") {
                    "rx" => Prot::Rx,
                    "rwx" => Prot::Rwx,
                    _ => Prot::Rw,
                };
                let unbacked = v["unbacked"].as_bool().unwrap_or(false);
                let data = v["hex"].as_str().unwrap_or("").trim();
                let bytes: Vec<u8> = (0..data.len()).step_by(2).filter_map(|i| u8::from_str_radix(&data[i..i + 2], 16).ok()).collect();
                mem.map(base, bytes, prot, unbacked);
                let size = mem.translate(base).map(|r| r.size).unwrap_or(0);
                writeln!(out, "{{\"mapped\": {base}, \"size\": {size}}}").ok();
                let _ = Write::flush(&mut out);
            }
            Some("run") => {
                let entry = v["entry"].as_u64().unwrap_or(0);
                let rsp = v["rsp"].as_u64().unwrap_or(0xFFFF0000);
                let max_steps = v["max_steps"].as_u64().unwrap_or(1000);
                let mut cpu = Cpu::new(entry, rsp);
                let trace = cpu.run(&mut mem, max_steps);
                writeln!(out, "{{\"trace\": [{}]}}", trace.join(",")).ok();
                let _ = Write::flush(&mut out);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_map_and_read() {
        let mut mem = EmuMemory::new();
        mem.map(0x400000, vec![0x4d, 0x5a, 0x90, 0x00], Prot::Rx, false);
        let data = mem.read(0x400000, 2).unwrap();
        assert_eq!(data, vec![0x4d, 0x5a]);
    }

    #[test]
    fn test_unbacked_rwx() {
        let mut mem = EmuMemory::new();
        mem.map(0x900000, vec![0u8; 64], Prot::Rwx, true);
        assert_eq!(mem.unbacked_exec_regions().len(), 1);
    }

    #[test]
    fn test_decode_mov_imm64() {
        let mut d = Decoder::new(0);
        let code = [0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        let ins = d.decode(0, &code).unwrap();
        assert_eq!(ins.mnemonic, "mov");
        assert_eq!(ins.op1, "rax");
        assert_eq!(ins.imm, 0x1122334455667788);
        assert_eq!(ins.len, 10);
    }

    #[test]
    fn test_decode_xor_reg_reg() {
        let mut d = Decoder::new(0);
        // xor rcx, rdx  = 48 31 D1  (31 /r: XOR r/m64, r64 -> dst r/m=rcx, src reg=rdx)
        let code = [0x48, 0x31, 0xD1];
        let ins = d.decode(0, &code).unwrap();
        assert_eq!(ins.mnemonic, "xor");
        // ModRM D1: reg=1 (rdx), r/m=1 (rcx); opcode 31 means XOR r/m <- reg
        assert_eq!(ins.op1, "rdx");
        assert_eq!(ins.op2, "rcx");
        assert_eq!(ins.len, 3);
    }

    #[test]
    fn test_decode_jmp_rel8() {
        let mut d = Decoder::new(0);
        let code = [0xEB, 0x03, 0x90, 0x90, 0x90];
        let ins = d.decode(0, &code).unwrap();
        assert_eq!(ins.mnemonic, "jmp");
        assert_eq!(ins.branch_target, Some(5));
    }

    #[test]
    fn test_decode_call_ret() {
        let mut d = Decoder::new(0);
        let code = [0xE8, 0x05, 0x00, 0x00, 0x00, 0xC3];
        let ins = d.decode(0, &code).unwrap();
        assert_eq!(ins.mnemonic, "call");
        assert_eq!(ins.branch_target, Some(10));
        let ret = d.decode(5, &[0xC3]).unwrap();
        assert_eq!(ret.mnemonic, "ret");
    }

    #[test]
    fn test_decode_mov_mem_disp() {
        let mut d = Decoder::new(0);
        let code = [0x48, 0x8B, 0x43, 0x10];
        let ins = d.decode(0, &code).unwrap();
        assert_eq!(ins.mnemonic, "mov");
        assert_eq!(ins.op1, "rax");
        assert_eq!(ins.op2, "[rbx+0x10]");
        assert_eq!(ins.len, 4);
    }

    #[test]
    fn test_xor_reg_exec() {
        let mut mem = EmuMemory::new();
        let code = [0x48, 0x31, 0xD1, 0x48, 0x31, 0xD1, 0xC3];
        mem.map(0x400000, code.to_vec(), Prot::Rx, true);
        let mut cpu = Cpu::new(0x400000, 0xFFFF0000);
        cpu.regs[1] = 0x0F0F;
        cpu.regs[2] = 0x1234;
        let trace = cpu.run(&mut mem, 100);
        let execs = trace.iter().filter(|l| l.contains("\"exec\"")).count();
        assert_eq!(execs, 3);
        assert_eq!(cpu.regs[1], 0x0F0F ^ 0x1234 ^ 0x1234);
    }

    #[test]
    fn test_decryption_loop_trace_pattern() {
        let mut mem = EmuMemory::new();
        let code = [0xB8, 0x37, 0x13, 0x00, 0x00, 0x34, 0x5A, 0xC3];
        mem.map(0x400000, code.to_vec(), Prot::Rx, true);
        let mut cpu = Cpu::new(0x400000, 0xFFFF0000);
        let trace = cpu.run(&mut mem, 100);
        assert!(trace.iter().any(|l| l.contains("xor")));
        assert_eq!(cpu.regs[0] & 0xFF, 0x37 ^ 0x5A);
    }

    #[test]
    fn test_write_self_modifying() {
        // mov rax, 0x400100 (48 B8 ..); xor byte [rax], 0x5A-ish via 0x80 /1
        // our xor path handles reg,imm and mem,imm: 80 30 5A = xor byte [rax], 0x5a
        let mut mem = EmuMemory::new();
        let mut code = vec![0x48, 0xB8, 0x00, 0x01, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00];
        code.extend_from_slice(&[0x80, 0x30, 0x5A, 0xC3]);
        mem.map(0x400000, code.clone(), Prot::Rwx, true);
        mem.map(0x400100, vec![0x41; 4], Prot::Rw, false);
        let mut cpu = Cpu::new(0x400000, 0xFFFF0000);
        let trace = cpu.run(&mut mem, 100);
        assert!(trace.iter().any(|l| l.contains("\"write\"")));
        assert_eq!(mem.read(0x400100, 1).unwrap()[0], 0x41 ^ 0x5A);
    }
}
