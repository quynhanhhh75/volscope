# VolScope 1.0

Memory forensics for incident response. Pure Python, no external analysis
libraries, so you can open the source and see exactly how the kernel
structures are walked.

I started this to learn how Windows actually manages things at runtime: page
tables, VAD trees, EPROCESS, registry hives in RAM. Writing a real parser for
each structure beats reading docs and forgetting them. It grew into a
full toolkit that covers an investigation end to end: load a dump, list
processes, hunt anomalies, analyze captured traffic, produce a report.

## What's inside

**Dump reading.** Auto-detects the format: raw/vmem, kernel dump, minidump,
BMP, lime, Linux kdump. Translates virtual to physical addresses through
x86 two-level and PAE page tables. Everything else builds on this layer.

**Windows internals.** Finds KPCR then KdVersionBlock to get the real KDBG,
then derives EPROCESS offsets instead of hardcoding them per build. This was
the hardest part to get right, but it pays off: any dump runs, no profiles
needed. Walks PsActiveProcessHead for the process list, PsLoadedModuleList
for drivers. PsScan looks for the `Pro` pool tag to find terminated
processes. Diffing the two lists is how DKOM gets caught: a process unlinked
from the list but still sitting in the pool. VAD walking per process, VAD
based malfind, registry hives read straight from RAM (CMHIVE) or carved from
a disk image.

**Network.** Hand-written PCAP/PCAPNG parser, TCP reassembly by sequence
number, HTTP carving. Beacon detection based on inter-arrival timing with
jitter tolerance, DNS tunneling via label entropy. Run it directly:
`volscope net file.pcap`.

**Disk.** NTFS from scratch: MBR, boot sector, $MFT runlist, MFT records,
file recovery including deleted entries. Prefetch and Event Log triage
included.

**C2.** Config extraction for 6 frameworks: Cobalt Strike (TLV XOR), Sliver,
BRc4, Havoc, Mythic, Empire. Plus language detection for malware samples:
Go, Rust, .NET, Python, Nim (gopclntab and runtime strings).

**Automation.** Auto-DFIR merges memory + PCAP results, scores risk, maps
to MITRE ATT&CK, quarantines artifacts, and generates YARA/Sigma/Suricata
rules. Audit trail with SHA-256 + BLAKE3 on every step for chain of custody.

**Rule languages.** Four file types so others can write rules without
touching Python:

- `.vls` kernel struct declarations per build, loaded at runtime
- `.vlss` hunt scripts, C++/Python hybrid, with `on_process`, `emit`, `read_va`
- `.vlscr` cipher decoders (RC4, rolling XOR, AES, ChaCha20, LZNT1 shipped)
- `.vlsr` auto-reverse playbooks that brute-force decoders over a memory region

The shellcode emulator sandbox has a Rust core (CPU/MMU) and a Haskell
analysis layer, runs in Docker with networking disabled.

There's also an MCP server speaking JSON-RPC over stdio if you want to hook
a chatbot into the pipeline.

## Usage

```
pip install -e .
volscope psxview memory.img        # process list + DKOM diff
volscope pslist2 memory.img        # KDBG walk
volscope malfind2 memory.img       # VAD malfind
volscope c2scan memory.img         # 6 C2 frameworks
volscope net traffic.pcap          # beaconing + DNS tunnel + HTTP carve
volscope disk image.raw           # NTFS triage + registry
volscope autodfir memory.img --pcap traffic.pcap    # end-to-end
volscope vls --script-dir rules --run memory.img   # run hunt scripts
volscope shell memory.img          # interactive shell
```

## Tested against real data

Two public NIST (CFReDS) datasets run in CI so the parsers stay honest
beyond synthetic dumps:

- **xp-laptop-2005-07-04-1430.img** (Windows XP SP2, 512 MB): KDBG located,
  EPROCESS offsets derived correctly (pid 0x84, links 0x88, name 0x174...),
  full 40 processes, 126 drivers. PsXview catches `dd.exe` and a few other
  processes missing from the linked list (unlinked). Two independent runs
  produce identical output.
- **schardt.raw** (4.87 GB NTFS drive, Hacking Case): full $MFT parse,
  SYSTEM/SOFTWARE/SAM hives recovered, deleted hacking-case files like
  nc.exe and tftp.exe found.

One caveat worth knowing: the C2 signature that scans for the `0xDEADBEEF`
magic (Havoc) fires on clean lab images. That byte pattern is too common to
trust alone. If you use the C2 module, combine indicators instead of acting
on a single magic hit.

## Tests

```
python -m pytest tests -q
```

152 tests. The samples/ directory contains synthetic dumps in every supported
format so tests run without Windows. scripts/create_real_windbg_dump.ps1 is
there if you have a Windows box and want to generate a real kernel dump to
compare against.
