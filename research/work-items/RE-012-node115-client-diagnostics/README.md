# RE-012 | How does #115 construct a disconnected TCP error?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component transport. Source base `043140db1f03cf49f10d462436a5f385ad28abb3`
with the earlier [deadline](../RE-012-node115-client-deadlines/README.md)
and [client](../RE-012-node115-tcp-client/README.md) work. Changes affect
[Client::disconnected](../../../src/net-utils/src/tcp/client.rs) and
[the boundary tests](../../../src/net-utils/src/tcp/client/tests.rs).

## Observation and implementation

The write poll and an inlined response read have the same missing-stream
branch. [Trace](trace.py) saves the two instruction spans and checks the
following operands against the artifact.

| Operation | Write | Response read |
| --- | --- | --- |
| Compare the first word to 2 | 0x5ab2eee | 0x59f808f |
| Load the 23-byte message at 0x93c582 | 0x5ab2ef7 | 0x59f8098 |
| Encode a literal with tag 0x2f | 0x5ab2f06 | 0x59f80a7 |
| Borrow the description at +0x98 | 0x5ab2f12 | 0x59f80b3 |
| Display via 0x582a220 | 0x5ab2f30 | 0x59f80d1 |
| Debug via 0x5829ea0 | 0x5ab2f4f | 0x59f80f0 |
| Load the template at 0x4492a0 | 0x5ab2f5e | 0x59f80ff |
| Format via 0x64df6e8 | 0x5ab2f75 | 0x59f8116 |
| Convert owned message via 0x4ece230 | 0x5ab2fa3 | 0x59f8144 |

Both adapters start with separate 10,000-byte counters and dispatch through
the table at `0x64b0ec0`. Its 16-byte writer has alignment 8 and methods
at `0x14cd3b0`, `0x57d66c0` and `0x57d6880`. The first adapter formats
Arguments. The second calls `0x4f0d8d0`, which dispatches to quoted string
formatting via `0x64df700`. Exact exhaustion adds `[...]`. The quotes and
escaped bytes consume the same budget as the text, and a partial UTF-8
character is discarded. The inferred Rust implementation borrows the
description throughout and removes the intermediate full quoted String.
It makes no claim about allocator totals or execution time.

## Comparison limits

[Raw objects](rebuilt.hex) follow [record](records.json) order. The
write poll remains unmatched at 3,053 native versus 1,503 rebuilt bytes.
Only its six diagnostic references are bound here. [The previous source](../RE-012-node115-client-deadlines/client-before-streaming.txt)
produced 1,389 bytes. A separate [inline hint trial](control.json) left
an outlined call and produced 1,375 bytes. The current code inlines the
short wrapper, as observed at both callers. The deadline replay checks the
earlier record set with just the changed write body, its relocations and
the following offsets replaced. The historical bytes are retained.

All six supporting STT_FUNCs and their complete unwind FDEs total 603 bytes,
558 equal raw and 551/551 equal outside 13 four-byte PC32 or GOTPCREL fields.
Two are raw-equal. All six already have entries under foundation or ABCI.
No new window or gate is claimed. Full client polls, unwind tables, helper
closure, layout of the linked data and the transport denominator remain open.

## Reproduction

The [chunk writer](../RE-012-node115-chunk-write/README.md#earlier-client-replays)
subsequently changed the client and shared its deadline module. Use the
linked archived-input commands to reproduce these historical comparisons
in the current tree.

GNU objdump 2.47 with `-d -Mintel --no-show-raw-insn` at the FDE boundaries,
Python 3.14.10, Rust 1.95.0, LLVM 22.1.2, Tokio 1.53.1. Reuse the locked
[deadlines manifest](../RE-012-node115-client-deadlines/Cargo.toml). The
probe is compiled only.

```bash
p=research/work-items/RE-012-node115-client-diagnostics
d=research/work-items/RE-012-node115-client-deadlines
for out in work/transport115/clean2 work/transport115/clean; do
  CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --release --offline --locked --manifest-path "$d/Cargo.toml"
  python3 -B "$p/trace.py" "$out"
  python3 -B "$d/replay.py" "$out"
done
cargo +1.95.0 test --manifest-path src/net-utils/Cargo.toml --offline --locked \
  --features tcp-client --lib disconnected
(cd "$p" && sha256sum -c --quiet MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Offline validation](validation.txt) covers both diagnostic tests, 44 default tests and 105 all-feature tests each in debug and release. The [earlier repository-wide run](../RE-012-node115-admission-diagnostics/validation.txt) had 79 failures in 1,793 test files and predates this work.
- Proof of change: Both builds agree on the six functions. The replay rejects 551 individual unmasked byte changes and 13 redirected operands, verifies the writer method table and checks all earlier deadline comparisons.
- Runtime logs: [Offline logs](validation.txt) cover static reads and local test fixtures. No captured execution, external traffic, private keys or chain actions.
