# RE-001 · #11360 / #3929 · Gossip greeting and terminal reply, worker 19

Component: transport / node-runtime. Target exclusively Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet adds paired interpreted encoder/decoder checks and an interpreted
frame-construction prefix. It does **not** close #11360 or its successful
first-request/network acceptance gates. New analysis and model are MIT.

## Bounded connection sequence

The offline example requests state with the default broadcast group. The
listener is the registered `0x2ad0db0` path, with its configuration shortcut
inactive and its quorum predicate returning false. These are explicit input
premises, not observations of a running peer. No actual connection is made.

| Step | Bytes / control | #115 evidence |
| --- | --- | --- |
| Connect | IPv4 peer address supplied externally, port 4001; TCP handshake bytes unknown | Queue selector zero reaches `0x2b6804e`; u16 table `0x607018` is 4001. Prior first-connect packet traces to `0x475b2e0`. Socket success is assumed here. |
| First request / greeting, client → server | `00 00 00 03 00 01 00 00` | `0x2cd8270` emits `send_abci=1, broadcast_group=0, Live=0`; `0x2b7a290` constructs length-BE32, marker zero, payload. Listener `0x2b79e30 → 0x2700010 → 0x2ce1590` reads the greeting. |
| Decision | `send_abci=1`, configuration !=4, quorum predicate false | `0x2ad1793..0x2ad17ab` calls slot `0x64e7348` and branches to `0x2ad1cdd` on zero AL. This precedes peer verification/admission. |
| Reply, server → client | `00 00 00 01 00 02` | `0x2ad1d8f..0x2ad1da4` constructs niche `2^63+1`; slot `0x64e7330` schedules rejection send. Writer `0x5820410` emits tag 2; shared framing builds the six bytes. `0x5821aa0` decodes the unit reply to the same niche. |
| Stop | No successful post-greeting application request is reconstructed | Connector tag-2 arm `0x5a67abb` stores raw error byte **0x36**, then joins `0x5a67bc4`; it does not take the tag-3 stream-retention arm. Actual task completion, socket close and retry are outside this replay. |

`sequence.json` records this ordering and its unknowns. The greeting is itself
an initial request. A distinct successful first application request is still
unknown here; there is no fabricated `ClientBlocks` request appended to this
stream. Port-4002 RPC and port-3999 ABCI fixtures must not be silently joined to
this port-4001 connection.

Acceptance control: all four valid compact greetings encode and decode, and
unit reply 3 decodes successfully. The tag-3 connector arm retains the stream
only with `send_abci=false` (`0x5a67aca..0x5a67acd`). Thus a valid reply codec is
not by itself acceptance of a state request. Unit replies 4 and 5 also decode;
this does not turn their rejection outcomes into successful admission.

## New differential evidence

`replay.py` independently authors the small prefix schema and compares it with
`tools/x86_115.py` interpreting authenticated ELF bytes. It checks:

- 120 greeting decoder rows: four field pairs, compact/u16/u32 encodings and
  a suffix, seven budgets, plus eight truncation/invalid-field controls.
- 19 reply decoder rows: unit tags 2–5 in compact/u16/u32/suffix forms and
  empty, unknown-tag and budget controls. Both target output → authored bytes
  and authored bytes → target decoded values are checked.
- Eight exact frame constructions (four greetings, four unit replies), from
  sender entry to the body-copy call at `0x2b7a79e`. This is a prefix, not a
  completed asynchronous write or target frame-reader execution.
- Four deliberately altered interpreter input-code controls: changed final
  greeting tag, bool threshold, scalar charge, and removed frame byte swap.
  Each changes its result. Mutations stay in interpreter memory.

Three compact bytes consume a charge of **nine**, so budget eight rejects
before reading the ID, whereas nine accepts. Expanded u32 encodings consume
11 wire bytes but still charge nine. A suffix is left unread. The `Live` tag
is zero, not a recovered protocol-version field. None of these facts establishes
current-network compatibility. Error tags checked are 0 (truncated), 2 (limit),
3 (integer type), 5 (enum value), and 8 (bool value).

The short-u32 decoder at `0x5822490` and type-error constructor `0x5822700`
are interpreted through their actual RELATIVE bindings, not replaced by a
schema stub. No codec helper on these selected paths is stubbed. The reply
copy uses an explicit memcpy model. Writers receive sufficient capacity;
allocator growth/error paths are excluded. Framing uses a synthetic successful
allocation and stops after memcpy, before I/O, timers or scheduling. It does
not claim syscall results, full async caller execution or unwinding coverage.

## Evidence and reproduction

From repository root:

```sh
python3 -B research/work-items/RE-001-i11360-w19-gossip-greeting-roundtrip/replay.py
(cd research/work-items/RE-001-i11360-w19-gossip-greeting-roundtrip && sha256sum -c MANIFEST.sha256)
```

Default replay is read-only, compares every measurement and static record and
fails on drift. `--record` is the explicit packet-local regeneration option.
The captured executable is only read as data. No sockets, captured execution,
external services or chain data are used. No Rust implementation or compiler
identity is claimed; the Python program is an offline evidence model.

`static-evidence.json` retains complete FDE bounds/hashes for ten functions,
focused instruction bytes decoded from their containing FDE start, table bytes
and four RELATIVE bindings. Addresses are linked ELF VAs. Full FDE hashes bind
context; only the reported paths/windows are semantically analyzed. No byte
normalization, function-coverage percentage or milestone change is claimed.
`measurements.json` preserves the exact observed rows. `validation.json` records
checkout/origin commits, tools, helper hashes and checks. `offline.log` records
actual replay/check output. The repository's full suite/catalogue belongs to
the coordinator; it was not run by this packet.

Prior work supplied leads, not a new authorship claim: `RE-012-node115-peer-response-queue/first-connect`,
`greeting-send`, `greeting-frame`, `RE-012-node115-gossip-tcp-greeting`,
`RE-012-node115-gossip-listener-replies`, and
`RE-012-node115-gossip-outbound-candidates`. Their relevant files agree with
fetched origin/main at validation time; no prior files were modified.

Initial harness failures were retained in validation.json: indirect slots first
lacked relocation binding, memcpy is an imported slot rather than RELATIVE,
and the authored integer-error tag was corrected from 4 to observed 3 after
checking the complete 14-byte constructor. These were harness/model corrections,
not target discrepancies or bypassed failures.

Remaining blocker for a full successful sequence: the connection's next
application-message producer/consumer must be bound to this same admitted
stream and its flags. State/quorum production, complex greeting kinds 0/1,
frame-reader differential closure, peer policy, retry, actual receipt and all
live acceptance remain open. Next trace the tag-3 retained stream into its
first application message before joining any RPC request codec.
