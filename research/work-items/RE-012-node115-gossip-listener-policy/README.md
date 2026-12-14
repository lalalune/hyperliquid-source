# RE-012 — Which gossip listeners check the chain, roles and active streams?

Component `node-runtime`. The only target is Linux x86-64 node #115,
`artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Linked VAs below are hexadecimal. FDE end addresses are exclusive.

## Evidence

Change types: non-ui

Proof of change: the [Rust implementation](../../../src/node-runtime/src/connections.rs)
distinguishes a listener without admission state from a registered listener.
The registered path checks the startup chain and the caller's current
firewall and sentry sets. The previous one-stream duplicate rule rejected
a valid second stream. The registry now holds two independently expiring
claims per IP. The [startup entry](../../../src/node-runtime/src/gossip_config/startup.rs)
also rejects Local before attempting non-validator root selection. File
inspection remains available for all four chain names.

Test results and runtime logs: [validation.txt](validation.txt) records the
offline commands and results. The [TCP tests](../../../src/node-runtime/tests/tcp_greeting.rs)
use framed loopback traffic and cover all 16 role combinations, malformed
input on both listener types, verification order, repeated streams, ordinary
capacity and release. The [age test](../../../src/node-runtime/tests/connections_and_local_state.rs)
checks two timestamps one second apart. The [startup test](../../../src/node-runtime/tests/gossip_startup.rs)
covers absent, empty and nonempty root inputs with an unsupported chain.
The original ELF was only read. No public connections, chain actions,
keys, hosted CI or container runs are involved.

[records.json](records.json) stores the target digest, 29 complete
FDE hashes and offsets, 606 selected instructions with bytes and
Capstone text, 67 transfer or data operands, 12 RELATIVE destinations,
16 policy rows and 61 rejected one-byte mutations. The FDE array values
are end VA, file offset and body SHA-256. Each policy row gives the chain,
validator membership, sentry membership and continuation condition.
The count rows give the previous value, whether acquisition succeeds,
the count after the attempt and the result of releasing from the original
value. These are static branch expectations. No target execution was used.

## Chain from the command to the listener

* At 564ccf7 the extractor looks up the five bytes at 92a7be, `chain`.
  Length five and the immediates at 564cd20 and 564cd2b select Local
  (0). For seven bytes the overlapping little-endian comparisons select
  Sandbox (1), Testnet (2) or Mainnet (3). In particular, 564cd49 reads
  `Test` and 564cd50 supplies `tnet` for offset 3. Equality branches
  to 564cd9c, which writes 2 into BPL. At 564ceb5 the result goes to +90.
* The [command executor](../RE-012-node115-cli-execution-dispatch/)
  calls this extractor via 64e73c8 into stack+d0. The qword at +160 goes
  through +620 to parent+a0. The low byte is saved at parent+1e8. At
  2ae45cc and 2ae542f it is copied to parent+290, byte +70 of the poll
  object beginning at +220. The other executor calls 2b7b640, which
  invokes the same extractor and copies 98 bytes into the caller's
  buffer. A second 98-byte copy reaches parent+10 at 2cde55e.
* Both pollers save +70 at +72. Zero branches to 2aee9eb or 2cb9f2a.
  They pass the same 17-byte `unsupported chain` text from 605e45 or
  60f22a, with tagged length 23 hex, to the panic slot 64df6b8. This
  earlier check explains how the [standalone root selector](../RE-012-node115-gossip-startup-roots/)
  can still have a Local arm. The role table includes Local as an
  isolated helper case. The selected run entries cannot reach it.
* For a continuing chain the byte at +72 moves to +c9. It is at offset
  39 of the object at +90. Two 40-byte copies relocate it to +111 and
  +151 respectively. The load at 2aebda2 or 2cb73c2 saves it at +ad1.
  The two registered calls preserve AL across the conditional role
  clone via stack+40. Both constructors receive this byte in EDX.

| Startup calls | Constructor | First word from R8 | Vtable + 18 | Listener poll |
| --- | --- | --- | --- | --- |
| 2aecf5d, 2cb857d | 2ad5600 | zero | 64478f0 | 2ad5980 |
| 2aed23e, 2cb885e | 2ad5280 | retained pointer from +848 | 64478d0 | 2ad6560 |

The constructor copies 340 bytes starting at stack+80. The first word,
second input from R9 and selector occupy +d8, +e0 and +339. A null
first word selects sentinel 4 at 2ad5b87 or 2ad6767. Otherwise the
selector survives the separate ABCI counter construction. The state
at +160 consists of the first word, counter, second input and selector
at +178. A selector of 4 skips the three reference-count increments.
The independent byte at +28 is collapsed to 0 or 1 and passed through
+e8. This describes the branches without naming the original outer type.

## Task and admission handoff

The stack object at +48 contains the collapsed role byte, three words
at +c0/+c8/+d0 and the selector at +d8. A b0-byte copy to +228 puts
it at offset 98 in the 148-byte prefix beginning at +190. The listener
copies the prefix to +3390 and moves the 2ff8-byte future into +9390.
The task constructors copy the future to +3158, then copy 2ffc bytes
from four bytes earlier to +b4. Relative to task base +80 the future
starts at +38. The task poll callbacks all take this offset.

| Listener | Scheduling wrapper | Constructor | Table | Callback | Handler |
| --- | --- | --- | --- | --- | --- |
| 2ad5980 | 2b3f300 | 2cd1070 | 6449600 | 2b1d9a0 | 2accee0 |
| 2ad5980 | 2b403a0 | 2cd1970 | 6449790 | 2b26920 | 2accee0 |
| 2ad6560 | 2b3f120 | 2cd0e80 | 6449a60 | 2b22010 | 2ad0db0 |
| 2ad6560 | 2b3fc30 | 2cd2670 | 64498d0 | 2b24840 | 2ad0db0 |

Thus the selector at handler+128 is also context+90 for the context at
handler+98. On the selected checked path 2ad0f21 stores the context
pointer at +2b8. Its offset in the f00-byte copy at +220 is 98.
The outer f70-byte copy has a 70-byte prefix. The pointer reappears
at +2048 + 70 + 98 = +2150 and is saved at +2158. This links the
[previously observed reload calls](../RE-012-node115-gossip-reload-callers/)
to the producer and the second claim guard.

After the [greeting](../RE-012-node115-gossip-tcp-greeting/) both
handlers skip verification and admission for selector 4. The registered
path requires hash quorum only when send_abci is set. Verification
success tag 44 proceeds to 5a628d0 with context+78 as RDI, IPv4 as
ESI, send_abci as EDX and context as RCX. If the role byte is zero
the helper consults the firewall validator set. A hit or selector 2
goes to 5a628f3. Other misses consult the sentry set. A second miss
returns AL=1. The successful joins still perform the [capacity and
quota checks](../RE-012-node115-connection-limits/).

The subsequent +128 test skips acquisition for 4. Otherwise 64e7338
resolves to 4fac710. The key comes from the same peer dword, transferred
from +2200 through R14D to R13D on the selected success path. The
comparison at 4fac752 branches on an unsigned count of at least 2.
A successful increment retains a pointer and the peer dword. A null
result reaches the 55-byte already-connected message at 60567b.
The [release wrapper](../RE-001-node115-lu-acquire-release-callers/)
calls 4fb52e0, which decrements with a floor of zero and takes the
entry removal path for previous counts of at most one. The active
peer count visits each key once.

## Reproduction and limits

Run from the repository root on Linux x86-64 with Python 3.14,
Capstone 5.0.7, rustc 1.95.0 and the locked offline dependencies.

```bash
python3 -B research/work-items/RE-012-node115-gossip-listener-policy/verify.py
export CARGO_TARGET_DIR="$PWD/work/runtime-gossip-115/target" TMPDIR=/dev/shm
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime
(cd research/work-items/RE-012-node115-gossip-listener-policy && sha256sum -c MANIFEST.sha256)
```

These are selected static paths assuming the System V ABI, ordinary copy
semantics and no intervening alias writes. Native scheduling, wakeups,
exceptional cleanup, refreshing both membership sets and the verification
exchange remain outside this proof. The synchronous Rust registry uses
explicit release. When only an IP is supplied it releases the newest
timestamp first. The target's count alone does not order simultaneous
stream lifetimes. The diagnostic and adapter comparisons retain the
earlier two raw 52-byte matches and the 73-byte relocation-qualified match.
The complete role helper still differs in extent (1,535 rebuilt versus
2,082 target bytes). No new byte windows, normalization masks or progress
gate are requested. The next question is which startup inputs build the
role snapshots and how their updates affect a second admission.
