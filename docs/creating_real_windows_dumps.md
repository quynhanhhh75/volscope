# Creating Real Windows Kernel Dumps

How to generate a real Windows kernel dump (.dmp) to test the VolScope
parsers.

## Requirements

- Windows 10/11 or Windows Server 2019+
- Windows Debugging Tools (WinDbg / cdb) - download from:
  https://docs.microsoft.com/en-us/windows-hardware/drivers/debugger/
- Administrator privileges (run PowerShell as Admin)
- (Optional) Sysinternals NotMyFault - for a controlled BSOD:
  https://docs.microsoft.com/en-us/sysinternals/downloads/notmyfault

## Method 1: PowerShell Script (Recommended)

VolScope ships `scripts/create_real_windbg_dump.ps1` to automate this:

```powershell
# Open PowerShell as Administrator
cd C:\path\to\volscope\scripts

# FullDump (.dump /f - all physical memory)
.\create_real_windbg_dump.ps1 -DumpType Full -OutputPath C:\dumps\full.dmp

# BMPDump (.dump /ka - bitmap-based active memory)
.\create_real_windbg_dump.ps1 -DumpType BMP -OutputPath C:\dumps\bmp.dmp

# KernelMemoryDump (.dump /k - RDMP format, Win11 22H2+)
.\create_real_windbg_dump.ps1 -DumpType KernelMemory -OutputPath C:\dumps\kernel.dmp

# CompleteMemoryDump (.dump /f v2 - full RDMP, Win11 22H2+)
.\create_real_windbg_dump.ps1 -DumpType Complete -OutputPath C:\dumps\complete.dmp
```

## Method 2: Manual WinDbg/cdb

### Installing Windows Debugging Tools

1. Download the Windows SDK from: https://developer.microsoft.com/windows/downloads/windows-sdk/
2. During install, select "Debugging Tools for Windows"
3. Or download standalone: https://docs.microsoft.com/en-us/windows-hardware/drivers/debugger/

### Live kernel dump (no BSOD)

A live kernel dump needs no BSOD and is safe on a production machine:

```cmd
:: Open cmd as Administrator
:: cd to the folder holding cdb.exe (usually C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\)

:: FullDump
cdb -z "" -c ".dump /f C:\dumps\full.dmp; q"

:: BMPDump (active memory - active pages only)
cdb -z "" -c ".dump /ka C:\dumps\bmp.dmp; q"

:: KernelMemoryDump (RDMP format)
cdb -z "" -c ".dump /k C:\dumps\kernel.dmp; q"

:: CompleteMemoryDump (Full RDMP)
cdb -z "" -c ".dump /f C:\dumps\complete.dmp; q"
```

### Manual crash trigger (BSOD with BugCheck 0xE2)

**WARNING**: this will BSOD the machine. Back up first!

```powershell
# Open PowerShell as Administrator

# 1. Enable CrashOnCtrlScroll in the registry
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\i8042prt\Parameters" `
                 -Name "CrashOnCtrlScroll" -Value 1 -Type DWord

# 2. Configure the crash dump type
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl" `
                 -Name "CrashDumpEnabled" -Value 1 -Type DWord  # 1=Full, 5=BMP, 8=KernelMemory, 10=Complete

Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl" `
                 -Name "DumpFile" -Value "C:\dumps\crash.dmp" -Type String

# 3. Reboot
Restart-Computer

# 4. After boot, hold Ctrl and press ScrollLock twice
#    -> BSOD with BugCheck 0xE2 (MANUALLY_INITIATED_CRASH)
# 5. Reboot again, the dump lands at C:\dumps\crash.dmp
```

### Using Sysinternals NotMyFault (Recommended for crash dumps)

```cmd
:: Download NotMyFault from: https://docs.microsoft.com/en-us/sysinternals/downloads/notmyfault
:: Open cmd as Administrator

:: Trigger a BSOD with BugCheck 0xE2
notmyfault.exe -accepteula -crash
:: -> machine BSODs with BugCheck 0xE2
:: -> dump file at %SystemRoot%\Memory.dmp (default) or the configured path
```

## Method 3: Windows 11 22H2+ Live Kernel Dump (GUI)

Windows 11 22H2+ has "Live Kernel Memory Dump" in Task Manager:

1. Open Task Manager (Ctrl+Shift+Esc)
2. "Performance" tab -> System
3. Right-click -> "Create Live Kernel Memory Dump"
4. Pick "Full" (CompleteMemoryDump) or "Active memory" (BMP)
5. Save to C:\dumps\

## Verify the dump with VolScope

After generating a dump, copy the .dmp to a Linux machine and test:

```bash
# Auto-reverse format detection
volscope dump-info /path/to/full.dmp
# Output:
#   MagicSignature: PAGE (Windows kernel dump)
#   DumpType: 1 (FullDump) | 5 (BMPDump) | 8 (KernelMemoryDump) | 10 (CompleteMemoryDump)
#   DTB, BugCheck, KernBase, etc.

# Show kernel debug info
volscope kdbg /path/to/full.dmp
# Output:
#   - KdbgInfo: signature, DTB, bugcheck, etc.
#   - BugCheck: code + 4 params + name + explanation
#   - Context: CPU registers at crash time (RAX, RBX, RIP, EFlags, ...)
#   - Exception: code + name + address + params
#   - KdDebugger: KernBase, PsLoadedModuleList, PsActiveProcessCount, SizeOfEPROCESS
#   - DebugPort: KdDebuggerEnabled True/False + explanation
#   - KdNotPresent: KdDebuggerNotPresent True/False + KdpDebugStateSelect bits
#   - LoadedModules: real PsLoadedModuleList walk (ntoskrnl.exe, hal.dll, ntfs.sys, ...)

# Run the full pipeline
volscope scan /path/to/full.dmp --case-name real-test --pdf
# Output: /tmp/volscope/case_real-test/
#   - os_info.json
#   - timeline.csv
#   - anomalies.json
#   - plugins/ (18+ plugin results as JSON)
#   - report.html
#   - report.pdf
#   - summary.json
```

## Generate a WinDbg launch script

VolScope can emit scripts that auto-launch WinDbg at the crash RIP:

```bash
volscope windbg /path/to/full.dmp -o /path/to/output/
# Generates:
#   - analyze_dump.ps1 (PowerShell script)
#   - analyze_dump.bat (batch script)
#   - analyze_dump.py (Python script)
#   - volscope_workspace.txt (WinDbg commands)
#   - volscope_config.json (config)
```

Copy the scripts to a Windows machine and run:

```powershell
# Open PowerShell as Administrator
powershell -ExecutionPolicy Bypass -File C:\path\to\analyze_dump.ps1
```

The script will:
1. Find cdb.exe (Windows Debugging Tools)
2. Open the dump in cdb with the Microsoft symbol server path
3. Run these WinDbg commands:
   - `.reload /f nt=<KernBase>` - load ntoskrnl symbols at KernBase
   - `r` - show registers (matches the context record)
   - `kb` - kernel stack backtrace
   - `!analyze -v` - automatic crash analysis
   - `!analyze -show <BugCheck>` - decode the BugCheck
   - `u @$rip L20` - disassemble 20 instructions at RIP
   - `lm` - list modules
   - `!process 0 0` - list all processes (kernel mode)
   - `!vm` - virtual memory stats
4. Save the output to windbg_output.log

## Dump types VolScope supports

| Type | Value | WinDbg Cmd | Format | VolScope Support |
|------|-------|-----------|--------|-----------------|
| FullDump | 1 | `.dump /f` | Linear | OK Full |
| KernelDump | 2 | `.dump /k` | Legacy | OK (limited) |
| MiniDump | 4 | `.dump /m` | Mini | N/A (future) |
| BMPDump | 5 | `.dump /ka` | Bitmap | OK Full |
| LiveKernelBitmapDump | 6 | TaskMgr | Bitmap | OK Full |
| KernelMemoryDump | 8 | `.dump /k` v2 | RDMP | OK Full |
| KernelAndUserMemoryDump | 9 | `.dump /ka` v2 | RDMP | OK Full |
| CompleteMemoryDump | 10 | `.dump /f` v2 | Full RDMP | OK Full |

## Troubleshooting

### "cdb.exe not found"
- Install Windows Debugging Tools from the SDK
- Or download standalone from Microsoft
- Verify with `where cdb` after install

### "Dump file was not created"
- Check administrator permissions
- Check disk space (FullDump needs space = RAM size)
- Check registry `HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl`
- Check logs: `%SystemRoot%\System32\LogFiles\MemoryDmp\` (if present)

### "VolScope fails to parse the dump"
- Verify magic bytes: first 4 bytes = "PAGE" (0x50 0x41 0x47 0x45)
- Run `volscope dump-info dump.dmp` to auto-reverse
- Check the dump type: must be 1, 2, 5, 6, 8, 9, or 10

### "WinDbg script does not run"
- Verify the cdb.exe path
- Verify the dump file path (use full paths)
- Check ExecutionPolicy: `Set-ExecutionPolicy RemoteSigned`

## Sample dumps in VolScope

VolScope ships 5 synthetic dumps to test the parsers (no Windows needed):

```bash
# Generate synthetic dumps
python3 scripts/generate_win10_dump.py samples/win10_19041_test.raw  # raw dump
python3 scripts/generate_kernel_dump.py samples/win10_19041_kernel.dmp samples/win10_19041_bmp.dmp
python3 scripts/generate_rdmp_dump.py samples/win10_19041_rdmp_kernel.dmp samples/win10_19041_rdmp_complete.dmp

# Test
volscope dump-info samples/win10_19041_test.raw     # Windows raw
volscope dump-info samples/win10_19041_kernel.dmp   # FullDump
volscope dump-info samples/win10_19041_bmp.dmp      # BMPDump
volscope dump-info samples/win10_19041_rdmp_kernel.dmp     # KernelMemoryDump (RDMP)
volscope dump-info samples/win10_19041_rdmp_complete.dmp   # CompleteMemoryDump (Full RDMP)
```

Each synthetic dump contains:
- Win10 19041 KUSER_SHARED_DATA
- 27 EPROCESS structures (System, smss.exe, csrss.exe, svchost.exe, explorer.exe, ...)
- PEB + modules per process
- KDDEBUGGER_DATA64 with KernBase, PsLoadedModuleList, SizeOfEPROCESS
- 5 kernel modules (ntoskrnl.exe, hal.dll, ntfs.sys, win32k.sys, tcpip.sys)
- Network connections (one to a C2 on port 4444 - tests anomaly detection)
- 1 process with injected code (malfind)
- Context Record + Exception Record (for crash analysis)
- BugCheck 0x7B (INACCESSIBLE_BOOT_DEVICE)
