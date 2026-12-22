# Emulator sandbox

Run shellcode in an emulated environment, split into three parts:

1. `rust-core/` - real x86/x64 instruction decoder + tiny interpreter.
   Decodes prefixes / REX / opcodes / ModRM / SIB (MOV, ALU ops incl.
   `xor byte [rax], imm`, PUSH/POP, JMP/CALL/RET, LEA, Jcc, NOP/INT3),
   executes them over the region map, and emits a JSON instruction trace
   on stdout. Input protocol (one JSON per line on stdin):
   `{"op":"map","base":N,"prot":"rx|rwx|rw","unbacked":bool,"hex":"..."}`
   `{"op":"run","entry":N,"rsp":N,"max_steps":N}`
   Output: `{"mapped":N,"size":N}` per map, then
   `{"trace":[{"stepAddr":N,"stepKind":"exec|write|unknown_opcode","stepArg":"..."}]}`.
   Build: `cargo build --release` (10 unit tests: `cargo test`).
2. `haskell-brain/` - reads the trace JSON from stdin and reports:
   decryption loops (same addr executed >= 32 times), self-modifying code
   (addr both executed and written), VirtualAlloc/LoadLibrary-style API
   call sites, and a packed-shellcode conclusion. Build with GHC 9.6:
   `ghc -O2 -o volscope-emu-brain src/Main.hs`.
3. `docker-compose.yml` - runs both cores with `network_mode: none`,
   `read_only: true`, `cap_drop: ALL`.

End-to-end pipe:

    printf '%s\n%s\n' \
      '{"op":"map","base":4194304,"prot":"rwx","unbacked":true,"hex":"4831d14831d1c3"}' \
      '{"op":"run","entry":4194304,"rsp":4294901760,"max_steps":100}' \
      | rust-core/target/release/volscope-emu-core \
      | haskell-brain/volscope-emu-brain
