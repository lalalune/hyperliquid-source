# RE-012 #3927 error dispatch in four runtime callers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis on main bace178d7f plus this change. No captured program ran.

## What does delegate report for a malformed validator?

The [earlier CLI observation](../RE-012-node115-cli-command-factory/validator-reason/)
found the formatter case. This comparison connects both the validator and
the extractor to the same error representation. The validator slot at
0x64aace0 points to 0x56202e0, which jumps to 0x5654920. The callback
calls the address reader at 0x150d640. On error it drops the underlying
reason and writes tag 179 at 0x565495d. The Display call at 0x56549a8
uses 0x46ef710. The signed entry at 0x7d8c1c + 4 × 179 leads to 0x46f259a,
which writes 16 bytes from 0x455250, `Parse CValidator`. The caller then
drops the error at 0x5630000. The profile signer calls the same address
reader but formats its error at 0x1456ae0.

The command extractor separately writes tag 179 at 0x5655c08 before its
unwrap failure. Its Debug slot reaches 0x46ef6d0, which takes the address
of the forwarding routine at 0x46dd810. That routine dereferences its
argument and jumps through 0x64e28a0 to the same Display. The runtime
parser now returns the validator reason. The outer clap rendering and
the signer's full diagnostic remain outside this change.

## Caller and method evidence

| Inferred payload | Caller and displacement fields | Debug table | Size / align | Drop | Debug |
| --- | --- | --- | --- | --- | --- |
| anyhow error | 0x2a45950 +2910, +2973 | 0x6443e38 | 8 / 8 | 0x29ec070 | 0x1457040 |
| hyper error | 0x2ae1360 +608 | 0x6447428 | 8 / 8 | 0x2aaf970 | 0x2e723f0 |
| MessagePack encoding error | 0x4e09ab0 +236 | 0x649cc58 | 24 / 8 | 0x4df4c50 | 0x4e00bf0 |
| Command error | 0x5654bf0 +4137 | 0x64aae40 | 112 / 16 | 0x5630000 | 0x46ef6d0 |

All five sites pass a literal, table, location record address, stack
payload and literal length to 0x1680c30 through 0x64df6a0. The wallet
sites use `invalid validator wallet`. The other sites use the 43-byte
Result unwrap message. Both eight-byte payloads have identical unlinked
table bytes. The dynamic addends distinguish them.

[compile.py](compile.py) uses the [wallet](../RE-012-i3927-node-runtime-dec25-wave5/),
[server](../RE-012-node115-info-server-serve-poll/), [replica](../RE-012-node115-replica-serialization/)
and [typed error](../RE-011-i3917-bridge-typed-slots/) probes.
The server copy uses [server.lock](server.lock) with cached async-trait
0.1.92 and syn 3.0.10 for that macro, plus the vendored memchr 2.8.2.
The replica build also runs the existing synthetic frame generator.
The [retained CLI constructor](../RE-012-node115-cli-structopt-derive/)
provides its own body and PC32 field. Its unwind is not compared here.
The independently compiled `erased` coercion supplies the command table.

The original bridge drop differs at offsets 300, 301, 381, 382 and 449.
Taking the address of the std::io::Error destructor via a second Debug
table keeps the argument by reference. With this change all 842 bytes
agree outside the recorded fields. Two tail jumps and one call reach
0x5631740, which reads the field through its argument. The other two tail
jumps reach 0x563cec0, modeled by the probe's nested `tm::T` payload.
All 225 signed cells in four switches agree with compiler case offsets.
This experiment does not identify the original compiler inputs uniquely.

[compiler.json](compiler.json) keeps machine bytes, relocations and unwind
fields. Only symbol labels omit crate hashes, LLVM suffixes and anonymous
symbol hashes. [records.json](records.json) retains the raw comparison
offsets. The code comparison excludes four bytes per recorded PC-relative
field. The server caller and I/O helper have different trailing zero
counts in CFA instructions. Integrated replica Debug is 652 bytes against
796. The isolated formatter matches 796 bytes and its unwind. All four
complete 32-byte table sections compare raw equal. The verifier checks
the two absolute object relocations per table against RELATIVE addends
in the target. Other code destinations and whole-node identity stay open.

## Reproduce

Run from the repository root with the pinned compiler and cached crates.

```sh
P=research/work-items/RE-012-i3927-error-dispatch-tables
python3 -B "$P/verify.py"
python3 -B "$P/verify.py" --rebuild
python3 -B tools/run_tests.py --only test_node_runtime_error_dispatch_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Python 3.14.10, Rust 1.95.0, LLVM 22.1.2 on Linux x86-64.
The CLI tests exercise malformed hex, short inputs, padding, a split UTF-8
character, valid mixed case, the separate signer and 385 command vectors.
The replay rejects altered bytes, omitted, shifted and substituted slots,
a wrong switch arm and an exchanged helper.

Proof of change: [Four table records](records.json) and [the refreshed audit](../RE-012-i3927-relocation-audit/records.json)
show four additional covered addresses. No new function count or milestone.

Runtime logs: [Offline builds, comparisons and tests](offline.log).
