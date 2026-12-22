from __future__ import annotations
import argparse
import json
import logging
import os
import re
import sys
from pathlib import Path
from volscope import VolScope
from volscope.pipeline import PipelineConfig
from volscope.siem import SIEMConfig
from volscope.version import __version__

def cmd_scan(args: argparse.Namespace) -> int:
    if getattr(args, 'workers', None):
        os.environ['VOLSCOPE_WORKERS'] = str(args.workers)
    vs = VolScope(output_dir=args.output_dir)
    siem_config = None
    if args.siem:
        siem_config = SIEMConfig(mode='http' if args.siem.startswith('http') else 'file', http_url=args.siem if args.siem.startswith('http') else '', output_path=args.siem, http_token=args.siem_token or '')
    config = PipelineConfig(case_name=args.case_name, output_dir=args.output_dir, generate_html=not args.no_html, generate_pdf=args.pdf, build_timeline=not args.no_timeline, siem_config=siem_config)

    def _log(msg):
        print(f'  {msg}', flush=True)
    config.progress_callback = _log
    print(f'VolScope v{__version__} - DFIR/SOC memory forensics toolkit')
    print(f'  Dump: {args.dump_path}')
    print(f'  Case: {args.case_name}')
    print(f'  Output: {args.output_dir}')
    print()
    summary = vs.run_pipeline(args.dump_path, case_name=args.case_name, config=config)
    print()
    print('=== Summary ===')
    print(f"  OS: {summary.get('os_info', {}).get('os', 'unknown')} {summary.get('os_info', {}).get('kernel_version', '')}")
    print(f"  Plugins run: {len(summary.get('plugins_run', []))} ok, {len(summary.get('plugins_failed', []))} fail")
    if 'timeline' in summary:
        print(f"  Timeline events: {summary['timeline'].get('total_events', 0)}")
        print(f"  Anomalies: {summary['timeline'].get('anomalies_count', 0)}")
    print(f"  Results: {summary.get('case_dir', '')}")
    print(f"  Time: {summary.get('duration_sec', 0):.1f}s")
    print()
    outputs = summary.get('outputs', {})
    if outputs:
        print('Files output:')
        for fname, fpath in outputs.items():
            print(f'  {fname}: {fpath}')
    return 0 if not summary.get('errors') else 1

def cmd_detect(args):
    vs = VolScope()
    info = vs.detect_os(args.dump_path)
    print(json.dumps(info, indent=2, ensure_ascii=False, default=str))
    return 0

def cmd_plugin(args):
    vs = VolScope()
    result = vs.run_plugin(args.plugin_name, args.dump_path)
    if args.json:
        print(result.to_json())
        return 0 if not result.error else 1
    if args.csv:
        print(result.to_csv())
        return 0 if not result.error else 1
    print(f'Plugin: {result.plugin_name}')
    print(f'Dump: {result.dump_path}')
    print(f'OS: {result.os_detected}')
    print(f'Time: {result.duration_sec:.2f}s')
    if result.error:
        print(f'ERROR: {result.error}')
        return 1
    print()
    print(result.to_table(max_rows=50))
    return 0

def cmd_diff(args):
    vs = VolScope()
    result = vs.diff(args.baseline, args.infected)
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    return 0

def cmd_plugins(args):
    vs = VolScope()
    plugins = vs.list_plugins(os_filter=args.os)
    print(f'Total {len(plugins)} plugin')
    print()
    for name, desc in sorted(plugins.items()):
        print(f'  {name}')
        if args.verbose and desc:
            print(f'      {desc[:120]}')

def cmd_timeline(args):
    vs = VolScope()
    out = args.output or '/tmp/volscope/timeline.csv'
    result = vs.timeline.build(args.dump_path, output_path=out)
    print(f'Timeline written: {out}')
    print(f"  Total events: {result['total_events']}")
    print(f"  Anomalies: {len(result['anomalies'])}")
    if result['errors']:
        print(f"  Error ({len(result['errors'])}):")
        for e in result['errors'][:5]:
            print(f'    - {e}')
    return 0

def cmd_web(args):
    import uvicorn
    print(f'VolScope Web UI - http://{args.host}:{args.port}')
    print(f'  Dashboard: http://{args.host}:{args.port}/')
    print(f'  API docs:  http://{args.host}:{args.port}/docs')
    print(f'  WebSocket: ws://{args.host}:{args.port}/ws')
    print()
    uvicorn.run('volscope.web_v2:app', host=args.host, port=args.port, reload=args.reload, log_level=args.log_level)
    return 0

def cmd_dump_info(args):
    from volscope.plugins import PluginRegistry
    print(f'=== VolScope Dump Info (auto-reverse) ===')
    print(f'  File: {args.dump_path}')
    print()
    vs = VolScope()
    result = vs.run_plugin('windows.dumpinfo.DumpInfo', args.dump_path)
    if result.error:
        print(f'  ERROR: {result.error}')
        return 1
    print(result.to_table(max_rows=100))
    return 0

def cmd_kdbg(args):
    from volscope.plugins import PluginRegistry
    print(f'=== VolScope Kernel Debugger Info ===')
    print(f'  File: {args.dump_path}')
    print()
    vs = VolScope()
    plugins_to_run = ['windows.kdbginfo.KdbgInfo', 'windows.bugcheck.BugCheck', 'windows.context.Context', 'windows.exception.Exception', 'windows.kddebugger.KdDebugger', 'windows.debugport.DebugPort', 'windows.kdnotpresent.KdNotPresent', 'windows.loadedmodules.LoadedModules']
    for plugin_name in plugins_to_run:
        print(f'--- {plugin_name} ---')
        result = vs.run_plugin(plugin_name, args.dump_path)
        if result.error:
            print(f'  ERROR: {result.error}')
        else:
            print(result.to_table(max_rows=50))
        print()
    return 0

def cmd_kdump(args):
    print(f'=== VolScope Linux Kdump Info ===')
    print(f'  File: {args.dump_path}')
    print()
    vs = VolScope()
    result = vs.run_plugin('linux.kdumpinfo.KdumpInfo', args.dump_path)
    if result.error:
        print(f'  ERROR: {result.error}')
        return 1
    print(result.to_table(max_rows=100))
    return 0

def cmd_windbg(args):
    print(f'=== VolScope WinDbg Integration ===')
    print(f'  Dump: {args.dump_path}')
    print(f'  Output dir: {args.output_dir}')
    print()
    from volscope.integrations.windbg import WinDbgIntegration
    try:
        integration = WinDbgIntegration(args.dump_path)
    except Exception as e:
        print(f'  ERROR: Failed to parse dump - {e}')
        return 1
    c = integration.config
    print(f'  Crash RIP: {c.crash_rip:#x}')
    print(f'  BugCheck: 0x{c.bugcheck_code:X}')
    print(f'  KernBase: {c.kern_base:#x}')
    print(f'  DTB: {c.dtb:#x}')
    print(f'  Dump type: {integration.header.dump_type_name}')
    print()
    if args.output_dir:
        Path(args.output_dir).mkdir(parents=True, exist_ok=True)
        c.output_dir = args.output_dir
    scripts = integration.generate_all_scripts()
    print('Generated scripts:')
    for kind, path in scripts.items():
        print(f'  [{kind}] {path}')
    print()
    print('Usage:')
    print(f"  PowerShell: powershell -ExecutionPolicy Bypass -File {scripts['powershell']}")
    print(f"  Batch:      {scripts['batch']}")
    print(f"  Python:     python {scripts['python']}")
    print(f"  Workspace:  Copy commands from {scripts['workspace']} into WinDbg")
    integration.close()
    return 0

def cmd_read_phys(args):
    from volscope.parser import open_parser
    parser = open_parser(args.dump_path)
    try:
        addr = int(args.address, 0)
        size = int(args.size, 0)
        data = parser.read(addr, size)
        print(f'=== Physical {addr:#x} - {size} bytes ===')
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            hex_part = ' '.join((f'{b:02x}' for b in chunk))
            ascii_part = ''.join((chr(b) if 32 <= b < 127 else '.' for b in chunk))
            print(f'  {addr + i:#012x}: {hex_part:<48} {ascii_part}')
    finally:
        parser.close()
    return 0

def cmd_strings(args: argparse.Namespace) -> int:
    from volscope import toolkit
    from volscope.parser import open_parser
    parser = open_parser(args.dump_path)
    try:
        strings = toolkit.extract_strings(parser, min_len=args.min_len, encoding=args.encoding, limit=1000000)
    finally:
        parser.close()
    if args.grep:
        rx = re.compile(args.grep, re.IGNORECASE)
        strings = [s for s in strings if rx.search(s.text)]
    total = len(strings)
    shown = strings[:args.limit]
    if args.json:
        print(json.dumps([{'offset': s.offset, 'encoding': s.encoding, 'text': s.text} for s in shown], indent=2, ensure_ascii=False))
        return 0
    print(f'Total strings: {total} (showing {len(shown)})')
    for s in shown:
        print(f'  {s.offset:#012x} [{s.encoding:5}] {s.text}')
    return 0

def cmd_carve(args: argparse.Namespace) -> int:
    from volscope import toolkit
    from volscope.parser import open_parser
    parser = open_parser(args.dump_path)
    try:
        files = toolkit.carve_files(parser, max_files=args.max)
    finally:
        parser.close()
    if args.json:
        print(json.dumps(files, indent=2))
        return 0
    print(f'Carved: {len(files)} file')
    out_dir = None
    if args.output_dir and files:
        out_dir = Path(args.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
    for i, f in enumerate(files):
        line = f"  {f['type']:4} offset={f['offset']:#012x} size={f['size']}"
        if out_dir:
            parser2 = open_parser(args.dump_path)
            try:
                data = parser2.read(f['offset'], f['size'])
            finally:
                parser2.close()
            path = out_dir / f"carved_{i:04d}_{f['offset']:x}.{f['type']}"
            path.write_bytes(data)
            line += f' -> {path}'
        print(line)
    if not files:
        print('  (no embedded files found)')
    return 0

def cmd_hash(args: argparse.Namespace) -> int:
    from volscope import toolkit
    hashes = toolkit.file_hashes(args.dump_path)
    size = Path(args.dump_path).stat().st_size
    print(f'File: {args.dump_path} ({size} bytes)')
    for algo, digest in hashes.items():
        print(f'  {algo.upper():7} {digest}')
    return 0

def cmd_entropy(args: argparse.Namespace) -> int:
    from volscope import toolkit
    from volscope.parser import open_parser
    parser = open_parser(args.dump_path)
    try:
        regions = [r for r in toolkit.shannon_entropy(parser, window=args.window) if r['entropy'] >= args.threshold]
    finally:
        parser.close()
    print(f'High-entropy regions >= {args.threshold}: {len(regions)} (showing {min(len(regions), args.limit)})')
    for r in regions[:args.limit]:
        print(f"  {r['offset']:#012x} size={r['size']} entropy={r['entropy']}")
    return 0

def cmd_search(args: argparse.Namespace) -> int:
    from volscope import toolkit
    from volscope.parser import open_parser
    parser = open_parser(args.dump_path)
    try:
        hits = toolkit.search_pattern(parser, args.pattern, max_hits=args.limit)
    finally:
        parser.close()
    print(f'Found: {len(hits)} matches')
    for h in hits[:args.limit]:
        print(f"  {h['offset']:#012x} hex={h['variant']}")
    return 0

def cmd_read_virt(args: argparse.Namespace) -> int:
    from volscope import toolkit
    va = int(args.address, 0)
    size = int(args.size, 0)
    dtb = int(args.dtb, 0) if args.dtb else None
    data = toolkit.read_virtual(args.dump_path, va, size, dtb=dtb)
    print(f'=== Virtual {va:#x} - {size} bytes ===')
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hex_part = ' '.join((f'{b:02x}' for b in chunk))
        ascii_part = ''.join((chr(b) if 32 <= b < 127 else '.' for b in chunk))
        print(f'  {va + i:#014x}: {hex_part:<48} {ascii_part}')
    return 0

def cmd_psxview(args):
    from volscope.parser import open_parser
    from volscope.windows.psxview import PsXviewEngine
    parser = open_parser(args.dump_path)
    try:
        report = PsXviewEngine(parser).run()
    finally:
        parser.close()
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False, default=str))
        return 0 if report.get('supported') else 1
    if not report.get('supported'):
        print(f"  ERROR: {report.get('reason')}")
        return 1
    print(f"PsList (KDBG walk): {report['pslist_count']}  |  PsScan (pool tag): {report['psscan_count']}  |  Unique: {report['total_unique']}")
    if report.get('hidden_dkom'):
        print()
        print('HIDDEN PROCESSES (DKOM/unlinked):')
        for h in report['hidden_dkom']:
            print(f"  [CRITICAL] {h['name']!r} pid={h['pid']} offset={h['offset']}")
    else:
        print('  No DKOM hidden processes detected.')
    if report.get('removed_pool'):
        print('Only in PsList (not in pool scan):')
        for r in report['removed_pool'][:10]:
            print(f"  [MEDIUM] {r['name']!r} pid={r['pid']}")
    return 0

def cmd_pslist2(args):
    from volscope.parser import open_parser
    from volscope.windows.kdbg import KdbgEngine
    parser = open_parser(args.dump_path)
    try:
        eng = KdbgEngine(parser)
        ctx = eng.locate()
        if ctx is None:
            print('  ERROR: KPCR/KDBG not found in dump')
            return 1
        print(f'KDBG: build={ctx.build_number} kern_base={ctx.kern_base:#x} kdbg={ctx.kdbg_va:#x}')
        if args.json:
            out = {'kdbg': ctx.summary()}
            if ctx.arch == 'x86':
                lay = eng.derive_layout_x86()
                procs = eng.walk_processes(lay) if lay else []
                out['layout'] = lay.to_dict() if lay else None
                out['processes'] = [p.to_dict() for p in procs]
                out['modules'] = [m.to_dict() for m in eng.walk_modules()]
            print(json.dumps(out, indent=2, ensure_ascii=False, default=str))
            return 0
        if ctx.arch == 'x86':
            lay = eng.derive_layout_x86()
            if lay is None:
                print('  ERROR: could not resolve _EPROCESS layout')
                return 1
            print(f'Layout: {lay.to_dict()}')
            procs = eng.walk_processes(lay)
            print(f'PsList (ActiveProcessLinks walk): {len(procs)} processes')
            print(f"  {'PID':>6} {'PPID':>6} {'Name':<18} {'DTB':<12} PEB")
            for p in procs:
                print(f'  {p.pid:>6} {p.ppid:>6} {p.name:<18} {p.directory_table_base:#012x} {p.peb_virtual:#010x}' if p.peb_virtual else f'  {p.pid:>6} {p.ppid:>6} {p.name:<18} {p.directory_table_base:#012x} -')
            mods = eng.walk_modules()
            print(f"PsLoadedModuleList: {len(mods)} modules (use 'volscope modules2' for full list)")
        else:
            print('  Dump x64: use volscope plugin windows.pslist.PsList')
    finally:
        parser.close()
    return 0

def cmd_modules2(args):
    from volscope.parser import open_parser
    from volscope.windows.kdbg import KdbgEngine
    parser = open_parser(args.dump_path)
    try:
        eng = KdbgEngine(parser)
        mods = eng.walk_modules()
    finally:
        parser.close()
    print(f'PsLoadedModuleList: {len(mods)} modules')
    for m in mods:
        print(f'  {m.base:#012x} {m.size:>8} {m.name:<28} {m.full_path}')
    return 0

def cmd_malfind2(args):
    from volscope.parser import open_parser
    from volscope.windows.vad import MalfindEngine
    parser = open_parser(args.dump_path)
    try:
        report = MalfindEngine(parser).run()
    finally:
        parser.close()
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False, default=str))
        return 0
    findings = report.get('findings', [])
    print(f"Malfind (VAD-based): {report.get('scanned_processes', 0)} processes scanned, {len(findings)} findings")
    for f in findings[:20]:
        addr = f.get('vad_start', f.get('physical_offset', ''))
        print(f"  [{f.get('pid', 0)}] {f.get('process', ''):<18} {addr} {f.get('protection', '')} entropy={f.get('entropy', '')} sig={f.get('signature', '')[:16]}")
    if report.get('note'):
        print(f"  Note: {report['note']}")
    return 0

def cmd_c2scan(args):
    from volscope.parser import open_parser
    from volscope.windows.langdetect import C2ScanEngine
    parser = open_parser(args.dump_path)
    try:
        findings = C2ScanEngine(parser).hunt()
    finally:
        parser.close()
    print(f'C2Scan: {len(findings)} detections')
    for f in findings[:40]:
        ev = f.get('c2_urls') or f.get('user_agent') or f.get('matchesed') or ', '.join(f.get('sliver_evidence', []) or []) or f.get('evidence', '')
        print(f"  [{f.get('framework', f.get('c2', '?'))}] {f.get('offset', '')} {str(ev)[:100]}")
    if args.json:
        print(json.dumps(findings, indent=2, ensure_ascii=False, default=str))
    return 0

def cmd_langscan(args):
    from volscope.parser import open_parser
    from volscope.windows.langdetect import LangDetectEngine
    parser = open_parser(args.dump_path)
    try:
        eng = LangDetectEngine(parser)
        rows = eng.run().get('rows', [])
        implants = eng.scan_dump_go_implants()
    finally:
        parser.close()
    print(f'LangDetect: {len(rows)} processes with detected runtime')
    for r in rows:
        print(f"  pid={r['pid']:<6} {r['process']:<18} {r['lang']:<12} conf={r['confidence']}")
    sliver = [i for i in implants if i.get('is_sliver')]
    print(f"Go implants: {len(implants)} regions 'Go buildinf:', {len(sliver)} Sliver hits")
    return 0

def cmd_hivelist(args):
    from volscope.parser import open_parser
    from volscope.windows.registry import HiveListEngine
    parser = open_parser(args.dump_path)
    try:
        hives = HiveListEngine(parser).run()
    finally:
        parser.close()
    print(f'HiveList: {len(hives)} hive in RAM')
    for h in hives:
        print(f"  {h.get('full_path', ''):<48} {h.get('base_block', ''):<12} [{h.get('source', '')}]")
    return 0

def cmd_net(args):
    from volscope.network.detector import NetworkDetector
    report = NetworkDetector().full_report(args.pcap_path)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False, default=str))
        return 0
    info = report.get('pcap_info', {})
    print(f"PCAP: {info.get('path')} ({info.get('size', 0)} bytes, format={info.get('format')})")
    print(f"Flows: {report.get('flows', {}).get('flows', 0)} | HTTP tx: {report.get('http', {}).get('transactions', 0)}")
    beacons = report.get('beacons', [])
    print(f'C2 Beacon candidates: {len(beacons)}')
    for b in beacons[:10]:
        print(f"  [{b['severity']}] {b['src']} -> {b['dst']} packets={b['packets']} interval={b['mean_interval_sec']}s jitter={b['jitter_ratio']}")
    dns = report.get('dns_anomalies', [])
    print(f'DNS anomalies (tunnel/DGA): {len(dns)}')
    for d in dns[:10]:
        print(f"  [{d['severity']}] {d['domain']} entropy={d['entropy']} queries={d['queries']}")
    alerts = report.get('alerts', [])
    print(f'HTTP alerts: {len(alerts)}')
    for a in alerts[:10]:
        print(f"  [{a.get('type')}] {a.get('flow', '')} {a.get('detail', '')[:80]}")
    return 0

def cmd_correlate(args):
    from volscope.parser import open_parser
    from volscope.network.detector import correlate_network
    parser = open_parser(args.dump_path)
    try:
        result = correlate_network(parser, args.pcap_path)
    finally:
        parser.close()
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    return 0

def cmd_mcp(args):
    from volscope.mcp_server import VolScopeMCPServer
    server = VolScopeMCPServer()
    if args.list_tools:
        for t in server.list_tools():
            print(f"  {t['name']:<22} {t['description'][:90]}")
        return 0
    server.serve_stdio()
    return 0

def cmd_autodfir(args):
    from volscope.autodfir import AutoDfirEngine
    engine = AutoDfirEngine(args.output_dir, case_name=args.case_name)
    out = engine.run_full(args.dump_path, pcap_path=args.pcap)
    score = out['score']
    print(f"Auto-DFIR complete: risk={score['risk_score']}/100 ({score['level']})")
    print(f"  Findings: {score['finding_count']}")
    print(f"  MITRE: {', '.join(score['techniques'])}")
    print(f"  Kill chain: {score['kill_chain_counts']}")
    print(f"  Report: {out['report']}")
    print(f"  Artifacts: {out['quarantine_dir']}")
    print(f"  Rules: {out['rules_dir']} (YARA + Sigma + Suricata)")
    print(f"  Audit: {out['audit_trail']}")
    return 0

def cmd_disk(args):
    from volscope.disk.ntfs import NtfsImage
    from volscope.disk.artifacts import DiskArtifactsTriage
    img = NtfsImage(args.image_path)
    img._load_mft_data()
    print(f'Image: {args.image_path}')
    print(f'Partition: {img.part.fs_type} @ {img.part.boot_offset:#x}, MFT records: {len(img.records)}')
    out_dir = args.output_dir or '/tmp/volscope/disk_triage'
    triage = DiskArtifactsTriage(img, out_dir)
    art = triage.run(max_prefetch=40)
    for h, p in art.get('hives', {}).items():
        print(f'  Hive {h}: {p}')
    print(f"  Prefetch parsed: {art.get('prefetch_count', 0)}")
    reg = triage.registry_triage()
    print(f"  ComputerName: {reg.get('computer_name', '')}")
    print(f"  UserAccounts: {', '.join(reg.get('user_accounts', []))}")
    for rk in reg.get('run_keys', []):
        print(f"  RunKey: {rk['name']} = {rk['value'][:80]}")
    for s in reg.get('services_suspicious', [])[:10]:
        print(f"  [SUSPICIOUS] {s['service']}: {s['imagepath'][:70]}")
    if args.json:
        print(json.dumps({'registry': reg, 'artifacts': art}, indent=2, ensure_ascii=False, default=str))
    return 0

def cmd_reg(args):
    from volscope.windows.registry import HiveParser
    data = Path(args.hive_path).read_bytes()
    hive = HiveParser(data, name=Path(args.hive_path).name)
    if not hive.valid:
        print('  ERROR: Not a valid hive (magic regf)')
        return 1
    if args.list_subkeys:
        for s in hive.list_subkeys(args.key_path):
            print(f'  {s}')
        return 0
    print(hive.print_key(args.key_path))
    return 0

def cmd_vls(args):
    from volscope.lang.orchestrator import VolScopeLangHub
    hub = VolScopeLangHub()
    if args.script_dir:
        hub.load_dir(args.script_dir)
    if args.run:
        result = hub.run_target(parser_path=args.run)
        print(json.dumps(result, indent=2, ensure_ascii=False, default=str)[:20000])
        return 0
    print(f'Loaded: {len(hub.loaded_files)} files')
    print(f'  Profiles (.vls): {len(hub.structs)} structs')
    print(f"  Decoders (.vlscr): {', '.join(sorted(hub.decoders))}")
    print(f"  Hunt scripts (.vlss): {', '.join(hub.hunt_scripts)}")
    print(f"  RE playbooks (.vlsr): {', '.join(hub.re_scripts)}")
    return 0

def cmd_bus_router(args):
    from volscope.bus.router import run_router
    print(f'VolScope DFIR-Bus {"Teamserver" if args.teamserver else "Router"} on {args.host}:{args.port}')
    if args.teamserver:
        print(f'  db: {args.db} | vault: {args.vault}')
    asyncio_run(run_router(args.host, args.port, teamserver=args.teamserver, db_path=args.db, vault_dir=args.vault))
    return 0

def asyncio_run(coro):
    import asyncio as _a
    return _a.run(coro)

def cmd_bus_demo(args):
    from volscope.bus.demo import main as demo_main
    return asyncio_run(demo_main())

def cmd_bus_adapters(args):
    import asyncio as _a

    async def _run():
        from volscope.bus.adapters import CLIToolAdapter, EmuCoreBridge, VolscopeBridge
        adapters = [VolscopeBridge()]
        try:
            adapters.append(EmuCoreBridge())
        except Exception as e:
            print(f'emu-core bridge skipped: {e}')
        for spec in (x for x in args.binaries.split(',') if x):
            name, _, path = spec.partition('=')
            adapters.append(CLIToolAdapter(name, path))
        tasks = [a.start(args.host, args.port) for a in adapters]
        print(f'Starting {len(adapters)} bus adapters against {args.host}:{args.port}')
        await asyncio.gather(*tasks)
    return asyncio_run(_run())
def cmd_soar(args):
    from volscope.soar import SoarEngine
    playbook = args.playbook
    if not playbook or playbook == 'builtin':
        import volscope
        playbook = Path(volscope.__file__).parent / 'soar_builtin.yaml'
    dry_run = not args.execute
    falcon = None
    if args.falcon_aid:
        from volscope.integrations.crowdstrike import FalconConfig, FalconClient
        cfg = FalconConfig(client_id=args.falcon_client_id or '', client_secret=args.falcon_client_secret or '')
        falcon = FalconClient(cfg, dry_run=dry_run)
    findings: list[dict] = []
    if args.dump_path:
        vs = VolScope(output_dir=args.output_dir)
        print(f'Collecting findings from {args.dump_path} ...')
        findings = vs.collect_soar_findings(args.dump_path)
    elif args.findings_json:
        findings = json.loads(Path(args.findings_json).read_text())
    print(f'SOAR playbook: {playbook} | findings: {len(findings)} | dry_run: {dry_run}')
    engine = SoarEngine.load(playbook, dry_run=dry_run, falcon=falcon, case_dir=args.output_dir)
    matches = engine.evaluate(findings)
    print(f'Matches: {len(matches)}')
    for m in matches:
        print(f'  [{m.rule.severity:>8}] {m.rule.rule_id}: {m.rule.description}')
        for ar in m.action_results:
            print(f'      {ar["status"]:>8} {ar["action"]}: {ar["detail"]}')
    report_path = Path(args.output_dir) / 'soar_report.json'
    report_path.parent.mkdir(parents=True, exist_ok=True)
    engine.save_report(report_path)
    print(f'Report: {report_path}')
    return 0

def cmd_shell(args):
    from volscope.parser import open_parser
    from volscope.windows.kdbg import KdbgEngine
    parser = open_parser(args.dump_path)
    engine = KdbgEngine(parser)
    print(f'VolScope Interactive Shell - dump: {args.dump_path}')
    print('  Commands: !pslist, !psxview, !malfind, !modules, !hex <phys> <size>, !readva <va> <size> <pid>')
    print('  Quit: exit')
    while True:
        try:
            line = input('volscope> ').strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not line or line in ('exit', 'quit'):
            break
        try:
            if line == '!pslist':
                lay = engine.derive_layout_x86()
                for p in engine.walk_processes(lay) if lay else []:
                    print(f'  {p.pid:>6} {p.name:<18} dtb={p.directory_table_base:#x}')
            elif line == '!psxview':
                from volscope.windows.psxview import PsXviewEngine
                r = PsXviewEngine(parser, engine).run()
                for h in r.get('hidden_dkom', []):
                    print(f"  [DKOM] {h['name']} pid={h['pid']} @ {h['offset']}")
                print(f"  pslist={r.get('pslist_count')} psscan={r.get('psscan_count')}")
            elif line == '!malfind':
                from volscope.windows.vad import MalfindEngine
                r = MalfindEngine(parser, engine).run()
                for f in r.get('findings', [])[:10]:
                    print(f"  [{f.get('pid')}] {f.get('vad_start', f.get('physical_offset'))} {f.get('reason', '')}")
            elif line == '!modules':
                for m in engine.walk_modules():
                    print(f'  {m.base:#012x} {m.size:>8} {m.name}')
            elif line.startswith('!hex'):
                _, addr, size = (line.split() + ['0', '64'])[:3]
                addr_i = int(addr, 0)
                data = parser.read(addr_i, int(size, 0))
                for i in range(0, len(data), 16):
                    chunk = data[i:i + 16]
                    print(f"  {addr_i + i:#012x}: {' '.join((f'{b:02x}' for b in chunk)):<48} {''.join((chr(b) if 32 <= b < 127 else '.' for b in chunk))}")
            elif line.startswith('!readva'):
                _, va, size, pid = (line.split() + ['0', '64', '0'])[:4]
                from volscope.windows.paging86 import X86Translator, detect_pae_mode
                lay = engine.derive_layout_x86()
                proc = next((p for p in engine.walk_processes(lay or []) if p.pid == int(pid, 0)), None)
                if proc is None or not proc.directory_table_base:
                    print('  PID has no DTB')
                    continue
                tr = X86Translator(parser, proc.directory_table_base, detect_pae_mode(parser, proc.directory_table_base))
                data = tr.read_virt(int(va, 0), int(size, 0))
                print('  ' + data[:int(size, 0)].hex())
            else:
                print('  Unknown command. Use !pslist, !psxview, !malfind, !modules, !hex, !readva')
        except Exception as e:
            print(f'  Error: {e}')
    parser.close()
    return 0

def build_parser():
    parser = argparse.ArgumentParser(prog='volscope', description='VolScope - DFIR/SOC memory forensics toolkit end-to-end', formatter_class=argparse.RawDescriptionHelpFormatter, epilog='Examples:\n  volscope scan dump.raw --case-name incident-001\n  volscope detect dump.raw\n  volscope plugin windows.pslist.PsList dump.raw --json\n  volscope psxview dump.raw\n  volscope net traffic.pcap\n')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose logging')
    parser.add_argument('--version', action='version', version=f'VolScope v{__version__}')
    subparsers = parser.add_subparsers(dest='command', help='Commands con')
    p_scan = subparsers.add_parser('scan', help='Run the end-to-end DFIR/SOC pipeline')
    p_scan.add_argument('dump_path', help='Path to memory dump')
    p_scan.add_argument('--case-name', default='case')
    p_scan.add_argument('--output-dir', default='/tmp/volscope')
    p_scan.add_argument('--no-html', action='store_true')
    p_scan.add_argument('--no-timeline', action='store_true')
    p_scan.add_argument('--pdf', action='store_true')
    p_scan.add_argument('--siem', help='SIEM URL or file path')
    p_scan.add_argument('--siem-token', help='Bearer token for SIEM HTTP')
    p_scan.add_argument('--workers', type=int, default=None, help='Number of parallel plugin workers (default: 4)')
    p_scan.set_defaults(func=cmd_scan)
    p_detect = subparsers.add_parser('detect', help='Detect OS profile')
    p_detect.add_argument('dump_path')
    p_detect.set_defaults(func=cmd_detect)
    p_plugin = subparsers.add_parser('plugin', help='Run a single plugin')
    p_plugin.add_argument('plugin_name', help='Plugin name (e.g. windows.pslist.PsList)')
    p_plugin.add_argument('dump_path')
    p_plugin.add_argument('--json', action='store_true')
    p_plugin.add_argument('--csv', action='store_true')
    p_plugin.set_defaults(func=cmd_plugin)
    p_diff = subparsers.add_parser('diff', help='Diff two memory dumps')
    p_diff.add_argument('baseline', help='Baseline memory dump (clean)')
    p_diff.add_argument('infected', help='Infected memory dump')
    p_diff.set_defaults(func=cmd_diff)
    p_plugins = subparsers.add_parser('plugins', help='List available plugins')
    p_plugins.add_argument('--os', choices=['windows', 'linux', 'mac'])
    p_plugins.add_argument('--verbose', action='store_true')
    p_plugins.set_defaults(func=cmd_plugins)
    p_tl = subparsers.add_parser('timeline', help='Build a unified timeline')
    p_tl.add_argument('dump_path')
    p_tl.add_argument('--output', '-o')
    p_tl.set_defaults(func=cmd_timeline)
    p_web = subparsers.add_parser('web', help='Start the Web UI')
    p_web.add_argument('--host', default='0.0.0.0')
    p_web.add_argument('--port', type=int, default=8000)
    p_web.set_defaults(func=cmd_web)
    p_info = subparsers.add_parser('dump-info', help='Auto-reverse engineer dump format')
    p_info.add_argument('dump_path', help='Path to memory dump')
    p_info.set_defaults(func=cmd_dump_info)
    p_kdbg = subparsers.add_parser('kdbg', help='Show Windows kernel debugger info')
    p_kdbg.add_argument('dump_path', help='Path to Windows kernel dump (.dmp)')
    p_kdbg.set_defaults(func=cmd_kdbg)
    p_kdump = subparsers.add_parser('kdump', help='Show Linux kdump info')
    p_kdump.add_argument('dump_path', help='Path to Linux kdump (.vmcore/.dmp)')
    p_kdump.set_defaults(func=cmd_kdump)
    p_windbg = subparsers.add_parser('windbg', help='Generate WinDbg launch scripts')
    p_windbg.add_argument('dump_path', help='Path to Windows kernel dump (.dmp)')
    p_windbg.add_argument('--output-dir', '-o', default=None, help='Output directory for scripts')
    p_windbg.set_defaults(func=cmd_windbg)
    p_read = subparsers.add_parser('read-phys', help='Read physical address bytes')
    p_read.add_argument('dump_path', help='Path to memory dump')
    p_read.add_argument('address', help='Physical address (e.g. 0x40000 or 262144)')
    p_read.add_argument('size', help='Bytes to read (e.g. 64 or 0x40)')
    p_read.set_defaults(func=cmd_read_phys)
    p_strings = subparsers.add_parser('strings', help='Extract ASCII/UTF-16 strings from the dump')
    p_strings.add_argument('dump_path')
    p_strings.add_argument('--min-len', type=int, default=6)
    p_strings.add_argument('--encoding', choices=['ascii', 'utf16', 'both'], default='both')
    p_strings.add_argument('--grep', default=None, help='Filter strings matchesing pattern (regex)')
    p_strings.add_argument('--limit', type=int, default=500)
    p_strings.add_argument('--json', action='store_true')
    p_strings.set_defaults(func=cmd_strings)
    p_carve = subparsers.add_parser('carve', help='Carve embedded file (PE/PNG/JPG/ZIP/PDF...)')
    p_carve.add_argument('dump_path')
    p_carve.add_argument('--output-dir', '-o', default=None, help='Directory for carved files')
    p_carve.add_argument('--max', type=int, default=100)
    p_carve.add_argument('--json', action='store_true')
    p_carve.set_defaults(func=cmd_carve)
    p_hash = subparsers.add_parser('hash', help='Hash the memory dump (MD5/SHA1/SHA256)')
    p_hash.add_argument('dump_path')
    p_hash.set_defaults(func=cmd_hash)
    p_entropy = subparsers.add_parser('entropy', help='Scan for high-entropy regions (packed/encrypted)')
    p_entropy.add_argument('dump_path')
    p_entropy.add_argument('--window', type=int, default=4096)
    p_entropy.add_argument('--threshold', type=float, default=7.0)
    p_entropy.add_argument('--limit', type=int, default=100)
    p_entropy.set_defaults(func=cmd_entropy)
    p_search = subparsers.add_parser('search', help='Search byte pattern (hex or text, ASCII+UTF-16)')
    p_search.add_argument('dump_path')
    p_search.add_argument('pattern', help='Pattern (text, or hex like "48b8ffE0")')
    p_search.add_argument('--limit', type=int, default=50)
    p_search.set_defaults(func=cmd_search)
    p_readv = subparsers.add_parser('read-virt', help='Read virtual address through x64 paging')
    p_readv.add_argument('dump_path')
    p_readv.add_argument('address', help='Virtual address (vd 0xFFFFF78000000000)')
    p_readv.add_argument('size', help='Bytes (vd 64)')
    p_readv.add_argument('--dtb', default=None, help='Directory Table Base override (hex)')
    p_readv.set_defaults(func=cmd_read_virt)
    p_psx = subparsers.add_parser('psxview', help='Diff PsList vs PsScan - DKOM hidden process detection')
    p_psx.add_argument('dump_path')
    p_psx.add_argument('--json', action='store_true')
    p_psx.set_defaults(func=cmd_psxview)
    p_pl2 = subparsers.add_parser('pslist2', help='PsList via KDBG: walk ActiveProcessLinks + auto-derived layout')
    p_pl2.add_argument('dump_path')
    p_pl2.add_argument('--json', action='store_true')
    p_pl2.set_defaults(func=cmd_pslist2)
    p_mod2 = subparsers.add_parser('modules2', help='Walk PsLoadedModuleList from KDBG (real driver list)')
    p_mod2.add_argument('dump_path')
    p_mod2.set_defaults(func=cmd_modules2)
    p_mf2 = subparsers.add_parser('malfind2', help='VAD-tree malfind + shellcode signatures')
    p_mf2.add_argument('dump_path')
    p_mf2.add_argument('--json', action='store_true')
    p_mf2.set_defaults(func=cmd_malfind2)
    p_c2 = subparsers.add_parser('c2scan', help='Extract C2 configs (CS/Sliver/BRc4/Havoc/Mythic/Empire)')
    p_c2.add_argument('dump_path')
    p_c2.add_argument('--json', action='store_true')
    p_c2.set_defaults(func=cmd_c2scan)
    p_lang = subparsers.add_parser('langscan', help='Detect runtime language (Go/Rust/.NET/Python) per process')
    p_lang.add_argument('dump_path')
    p_lang.set_defaults(func=cmd_langscan)
    p_hive = subparsers.add_parser('hivelist', help='List registry hives loaded in RAM (CMHIVE)')
    p_hive.add_argument('dump_path')
    p_hive.set_defaults(func=cmd_hivelist)
    p_net = subparsers.add_parser('net', help='Analyze PCAP: streams, HTTP carve, beaconing, DNS entropy')
    p_net.add_argument('pcap_path')
    p_net.add_argument('--json', action='store_true')
    p_net.set_defaults(func=cmd_net)
    p_corr = subparsers.add_parser('correlate', help='Correlate sockets in RAM with PCAP (PID ↔ C2)')
    p_corr.add_argument('dump_path')
    p_corr.add_argument('pcap_path')
    p_corr.set_defaults(func=cmd_correlate)
    p_mcp = subparsers.add_parser('mcp', help='Run VolScope MCP server (JSON-RPC 2.0 over stdio)')
    p_mcp.add_argument('--list-tools', action='store_true')
    p_mcp.set_defaults(func=cmd_mcp)
    p_adfir = subparsers.add_parser('autodfir', help='Auto-DFIR: MITRE mapping + quarantine + YARA/Sigma/Suricata')
    p_adfir.add_argument('dump_path')
    p_adfir.add_argument('--pcap', default=None, help='PCAP file for cross-correlation')
    p_adfir.add_argument('--case-name', default='case')
    p_adfir.add_argument('--output-dir', default='/tmp/volscope/autodfir')
    p_adfir.set_defaults(func=cmd_autodfir)
    p_disk = subparsers.add_parser('disk', help='NTFS disk triage: MFT, hives, Prefetch, persistence')
    p_disk.add_argument('image_path')
    p_disk.add_argument('--output-dir', default=None)
    p_disk.add_argument('--json', action='store_true')
    p_disk.set_defaults(func=cmd_disk)
    p_reg = subparsers.add_parser('reg', help='Read registry keys from an offline hive file')
    p_reg.add_argument('hive_path')
    p_reg.add_argument('key_path', nargs='?', default='')
    p_reg.add_argument('--list-subkeys', action='store_true')
    p_reg.set_defaults(func=cmd_reg)
    p_vls = subparsers.add_parser('vls', help='Load the .vls/.vlss/.vlscr/.vlsr rule ecosystem')
    p_vls.add_argument('--script-dir', default='volscope/lang/builtin')
    p_vls.add_argument('--run', default=None, help='Run scripts against a memory dump')
    p_vls.set_defaults(func=cmd_vls)
    p_soar = subparsers.add_parser('soar', help='Run SOAR playbook automation over findings')
    p_soar.add_argument('dump_path', nargs='?', default=None, help='Memory dump to collect findings from')
    p_soar.add_argument('--playbook', default='builtin', help='Playbook YAML path (default: builtin)')
    p_soar.add_argument('--findings-json', default=None, help='Use findings from a JSON file instead of a dump')
    p_soar.add_argument('--execute', action='store_true', help='Execute actions for real (default: dry-run)')
    p_soar.add_argument('--output-dir', '-o', default='volscope_cases/soar', help='Output directory')
    p_soar.add_argument('--falcon-aid', default=None, help='CrowdStrike AID for containment actions')
    p_soar.add_argument('--falcon-client-id', default=None, help='Falcon API client id')
    p_soar.add_argument('--falcon-client-secret', default=None, help='Falcon API client secret')
    p_soar.set_defaults(func=cmd_soar)
    p_bus = subparsers.add_parser('bus', help='DFIR multi-tool bus: router/teamserver, demo mesh, adapters')
    p_bus_sub = p_bus.add_subparsers(dest='bus_cmd')
    p_bus_router = p_bus_sub.add_parser('router', help='Start the bus router (broker)')
    p_bus_router.add_argument('--host', default='127.0.0.1')
    p_bus_router.add_argument('--port', type=int, default=9000)
    p_bus_router.add_argument('--teamserver', action='store_true', help='Enable persistence + vault + case sync')
    p_bus_router.add_argument('--db', default='dfir_teamserver.db')
    p_bus_router.add_argument('--vault', default='./vault')
    p_bus_router.set_defaults(func=cmd_bus_router)
    p_bus_demo = p_bus_sub.add_parser('demo', help='Run the demo mesh (router + forensic + REV nodes)')
    p_bus_demo.set_defaults(func=cmd_bus_demo)
    p_bus_adapters = p_bus_sub.add_parser('adapters', help='Start volscope + CLI + emu adapters as bus nodes')
    p_bus_adapters.add_argument('--host', default='127.0.0.1')
    p_bus_adapters.add_argument('--port', type=int, default=9000)
    p_bus_adapters.add_argument('--binaries', default='', help='Comma list of name=path CLI adapters (name=/usr/bin/yara)')
    p_bus_adapters.set_defaults(func=cmd_bus_adapters)
    p_sh = subparsers.add_parser('shell', help='WinDbg-style interactive shell over a memory dump')
    p_sh.add_argument('dump_path')
    p_sh.set_defaults(func=cmd_shell)
    return parser

def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    log_level = logging.DEBUG if getattr(args, 'verbose', False) else logging.INFO
    logging.basicConfig(level=log_level, format='%(asctime)s [%(levelname)s] %(name)s: %(message)s', datefmt='%H:%M:%S')
    if not args.command:
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print('\nAborted', file=sys.stderr)
        return 130
    except Exception as e:
        logging.exception(f'Error: {e}')
        return 1
if __name__ == '__main__':
    sys.exit(main())
