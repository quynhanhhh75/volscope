# volscope-agent

Endpoint collection agent, compiled with Go into a single static binary, no
runtime to install:

- `volscope-agent.exe` - Windows x64
- `volscope-agent` - Linux amd64
- `volscope-agent-arm64` - Linux arm64

## Build

```
cd agent
bash build.sh        # needs Go 1.21+, builds all three targets
```

## What the agent does

On Windows it takes fast snapshots via `tasklist` and `netstat -ano`; for
deeper coverage the plan is to attach ETW providers
`Microsoft-Windows-Kernel-Process` / `Microsoft-Windows-Threat-Intelligence`
(see docs/ROADMAP.md). On Linux it reads `/proc` to catch fileless processes
(`memfd`, names tagged `(deleted)`).

When something looks off, the agent pushes one JSON telemetry line over TCP
to the server (`--server host:port`) and can trigger a local RAM dump
(`--dump`).

## Surviving kill attempts

If an adversary notices the agent, the first move is usually killing its
process. A few mitigations depending on the OS:

- Windows: run under Protected Process Light with service signing, or
  register `ObRegisterCallbacks` to block `PROCESS_TERMINATE` from outside
  processes; add a watchdog service that relaunches after `taskkill`.
- Linux: systemd unit with `Restart=always` + `ProtectSystem=strict`.

## Quick run

```
./volscope-agent --server 10.0.0.5:9090 --interval 15 --watch mimikatz.exe,procdump64.exe --dump
```
