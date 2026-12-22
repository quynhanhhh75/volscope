# DFIR-Bus: Multi-Tool Message Bus (Hub-and-Spoke)

VolScope tools talk to each other over a central broker (the Router), with
this repository's tools and any external tool (Ghidra, IDA, YARA, Unicorn,
Go services) plugging in as Nodes.

## Quick start

```bash
# 1. start the broker (teamserver = persistence + vault + sync)
python -m volscope bus router --teamserver --port 9000

# 2. run the demo mesh (forensics + REV + late joiner + Go node)
python -m volscope bus demo

# 3. expose VolScope itself + the emu core as bus nodes
python -m volscope bus adapters --port 9000
```

## Wire format (24-byte header, big endian)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         MAGIC 0x4D54         |    VERSION=1  |     TYPE      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     FLAGS     |   PRIORITY   |           SRC_ID              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           DST_ID             |          CASE_HASH             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        CORRELATION_ID                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                              SEQ                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        PAYLOAD_LENGTH                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        PAYLOAD (JSON / raw bytes)             |
+---------------------------------------------------------------+
```

- SRC/DST on the header let the router forward without decoding payloads.
- DST `0xFFFF` = any tool that provides the method (capability routing).
- CASE_HASH isolates concurrent investigations on a shared teamserver.

### Packet types

| Type   | Name           | Direction           | Purpose                                   |
|--------|----------------|---------------------|-------------------------------------------|
| 0x01   | REGISTER       | node -> router      | name + methods + subs, get node id        |
| 0x02   | DISCOVER       | node -> router      | who is online with what                   |
| 0x03   | CALL           | node -> node        | RPC request (by name or any-provider)    |
| 0x04   | REPLY          | node -> node        | RPC response (same correlation id)       |
| 0x05   | EVENT          | pub -> subscribers  | topic fan-out                             |
| 0x10   | SAMPLE_HANDOFF | forensics -> REV    | binary sample + arch/base/entry context   |
| 0x11   | IOC_FEEDBACK   | REV -> forensics    | extracted C2/keys/mutexes flow back       |
| 0x12   | ANNOTATE       | REV <-> REV         | function name/comment sync                |
| 0x20   | SYNC_REQUEST   | node -> teamserver  | give me case state since seq N           |
| 0x21   | SYNC_DATA      | teamserver -> node  | stored events/iocs/annotations            |
| 0x30-33| HELLO/CHALLENGE/AUTH/AUTH_OK | security handshake | HMAC challenge-response      |
| 0x40   | PING / 0x41 PONG | liveness           |                                           |
| 0xFF   | ERROR          | router -> node      | protocol/ACL/routing errors               |

### Flags

- `0x01/0x02/0x04` STREAM_START / STREAM_DATA / STREAM_END: batched
  streaming (e.g. 500 EPROCESS per frame) instead of one giant reply.
- `0x08` RAW_BINARY: payload is raw bytes (VAD dump, decrypted config).
- `0x10` ENCRYPTED: AES-256-GCM per session (see security.py).
- `0x20` COMPRESSED: payload zlib-compressed.

## Control plane vs data plane

The bus carries **metadata and small results only**. Bulk evidence stays on
the data plane: tools mmap the same dump file and exchange
`{"image_id": "mem01", "offset": 1048576, "size": 4096}` references.
MAX_PAYLOAD (8 MB) is enforced before any `readexactly` so a forged header
cannot exhaust broker memory.

## Security (security.py)

1. HMAC challenge-response handshake: HELLO(name, client_nonce) ->
   CHALLENGE(server_nonce) -> AUTH(HMAC-SHA256(PSK, name||c||s)). PSK from
   env `TOOL_BUS_PSK` or a 0600 key file, never hardcoded, never on the wire.
2. HKDF-SHA256 derives a per-connection session key from both nonces.
3. AES-256-GCM per-frame encryption: header bytes are AAD (any bit flip in
   SRC/DST fails decryption), SEQ doubles as the nonce (replay rejected).
4. Router-side ACLs: `AccessControl({'scanner': {'can_call': ['parser']}})`
   with deny-by-default policy for unknown tools.

## Teamserver (router.py, class TeamServer)

- SQLite WAL persistence: events / iocs / annotations / artifacts tables.
- Content-addressed artifact vault keyed by sha256 (dedup + custody).
- Case isolation: nodes declare `case_id`; events fan out per case only.
- SYNC_REQUEST/SYNC_DATA: late joiners and reconnects pull full history.
- `python -m volscope bus router --teamserver` to start one.

## SDKs

- Python: `volscope.bus.node.ToolNode` (call / emit / stream / handoff /
  ioc_feedback / annotate / sync_case / ping).
- Go: `volscope/bus/go-sdk` pure stdlib, bit-compatible 24-byte header,
  goroutine recv loop, concurrent calls by correlation id. Build:
  `cd volscope/bus/go-sdk && go build -o go-scanner .`

## Typical incident flow (the demo, `volscope bus demo`)

1. `mem-parser` scans a dump, emits `artifact.vad_region` (injected VAD).
2. `detection-engine` subscribes and raises an alert.
3. `mem-parser` hands the sample to REV via SAMPLE_HANDOFF.
4. REV reverses it, pushes IOC_FEEDBACK (C2 URL, RC4 key) + ANNOTATE back.
5. Every forensic tool subscribed updates its filters from the IOCs.
6. A late joiner SYNCs the entire case history and is instantly up to date.

## Tests

`tests/test_bus.py` (24 tests: protocol, security, router, teamserver,
ACL, vault, sync) and the bus/adapters cases in `tests/test_analysis.py`.
Cross-language Go<->Python RPC is verified in
`test_analysis.py::test_go_node_cross_language_rpc` when the Go binary is
built.
