# RE-008 #3926 · The RPC store statistics writer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 89ffc71b66. ELF VAs, ends exclusive.

## Where the two counts go

[The worker](../../../src/node115-consensus/src/rpc_updates.rs) supplies a
title and two labelled counts before applying the pending update. The
[earlier comparison](../RE-008-node115-rpc-store-counters/) identified the
nested array and left three compiler differences. [diag.rs](diag.rs)
preserves the worker's array order when building a tuple payload. One
concrete line from the [worker check](check.rs) is

```json
["2024-02-29T23:59:58.123",["Rpc store size stats",[["tx_hash_to_tx",1],["block_hash_to_signed_block",2]]]]
```

The worker calls the clocked writer at `0x4fafc80`. It calls the row
writer at `0x4e3f4a0`. At `0x50e36bc` and `0x50e36e8` the row selects
offsets 32 and 56. Both direct calls at `0x50e36e3` and `0x50e36f4`
select the same element serializer with the same array state. At
`0x50e3801` the row appends LF before calling the timed append.
The clock, label types and original crate partition remain inferences.

## Complete bodies

| Function | Raw equal | Outside compiler fields | Placed | Fields |
| --- | ---: | ---: | ---: | ---: |
| Row 0x50e3570–0x50e39d9 | 1,041 | 1,025/1,025 | 1,129/1,129 | 26 |
| Pair 0x5113a50–0x5113c96 | 537 | 530/530 | 582/582 | 13 |
| Unsigned decimal 0x50fc010 | 295 | 294/294 | 322/322 | 7 |
| Timed append 0x14c37f0 | 149 | 139/139 | 171/171 | 8 |
| Eight other dependencies | 1,235 | 1,222/1,222 | 1,366/1,366 | 36 |
| Same-link total | 3,257 | 3,210/3,210 | 3,570/3,570 | 90 |

The new [windows](../../byte-windows/consensus-rpc-statistics-writer.json)
cover only the foundation row and the vendored serde_json pair. The
decimal code, append, timestamp writer and adapter, four formatting
methods, error destructor and string escaper are dependency checks.

[proof.py](proof.py) follows both the clocked call and the test entry
to the same `put` in the linked Rust test. It matches complete compiler
STT_FUNC sections against actual target FDEs and independently replays
the test link. Only zero PC32, PLT32 and GOTPCREL fields with addend −4
are set, using destination minus field VA minus four. The target endpoints
come from the earlier instruction comparison. The verifier checks external
instruction positions, symbol roles, repeated destinations, distinct
reserve functions, GOT slots, imports, digit and escape tables, adapter
methods, source locations and labels. Source path prefixes differ.
The CIE, personality, call frame program and exception tables agree,
including 14 call-site ranges, after resolving record and address links.
[bodies.bin](bodies.bin) holds unaltered compiler bytes.
[records.json](records.json) lists every operand, hash and frame result.

## Which build choices matter

[build.py](build.py) reuses the MIT
[tuple writer probe](../RE-012-node115-tuple-line-writers/probe/),
its lock, unchanged itoa 1.0.11 and public dependencies under their
existing licenses. Only in a temporary serde_json 1.0.154 copy, it
keeps `collect_str` out of line and requests inlining of
`Formatter::begin_array_value`. No method body is edited. The expected
byte stream in the Rust test needs a buffer sized at runtime. Keeping
that additional variable-capacity allocation in the writer crate changes
the allocation branch and the initial spill. These are reproducible
compiler sensitivities. The original build choices are unknown.

[Offline results](offline.log) include three separate control builds.

* Flattening the two count pairs produces a 951-byte row.
* Giving the test buffer constant capacity restores the exact old
  1,132-byte object, including the save through RBX and the moved error block.
* Restoring the original array-value inline hint reproduces the old
  582-byte element. Its 11 unequal fixed bytes occupy offsets 31–34
  and 64–70 around the first-element branch and state update.

The earlier [clocked writer](../RE-008-node115-clocked-consensus-records/)
used a flat payload. [clock.rs](clock.rs) separately reproduces its
548-byte compiler body with the nested type, all 11 bindings and three
call-site ranges. This four-unit build exposes the generic flush path
using the [event writer model](../RE-008-node115-event-writer/join.py).
Its row is 986 bytes. The 12-function link has a 539-byte clocked
caller. The two reserve bodies are 127 bytes there against 142 each in
the target. A joint match of all 13 functions, the reserve paths, the
whole worker and complete node behavior remain open. No gate changes.

## Runtime and replay

Only the independently compiled Rust test runs, in a new temporary
directory. No captured executable or retained probe program runs. Four
checks cover the actual worker's pre-update handoff, all 3,721 pairs
from 61 decimal boundary values (456,524 bytes), escaping and UTF-8,
timestamp precision, and rollover to a new dated file. The replaced
probe liner opens its old file on flush and leaves it empty. The test
uses the probe's local sink and successful writes. The comparison does
not establish production file paths or behavior under I/O failure.

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc
1.95.0 and LLVM 22.1.2. The build uses cached Cargo inputs, O3, overflow
checks, PIE, one node codegen unit and ThinLTO. Run at the repository root.

```sh
p=research/work-items/RE-008-i3926-rpc-statistics-writer
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$p/build.py" --repeat --controls
CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_rpc_statistics_writer_115.py
```

The initial generation added `--write`. The replay compares without
rewriting. [The tests](../../../tests/test_rpc_statistics_writer_115.py)
also change every compiler byte, both extents of each function and each
of the six attributes of every relocation.
