# RE-001 #3906 | Critical-message accounting under the lock

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2c8b830a38326a5041ee81a401121a0a9045efdf plus the changes identified
in [offline.log](offline.log). Static ELF reads and independent Rust builds
only. The captured program never ran.

## Question and observations

Which events reach each table at 0x1509b70, and which return a destination?
The [caller under the lock](../RE-002-i11364-unwind-sweep-foundation-critical-locks/)
at 0x1544990 supplies the arguments. Capstone 5.0.7 decoded the complete
354-byte caller and 4,485-byte callee, 98 and 861 instructions respectively.
[Selected operands](instructions.txt) and [the replay log](observed.json)
identify the branches, numeric constants, format data and GOT bindings used
below. Offsets in the table are relative to the end of a bucket.

| State | Lookup | Key | Observed fields |
| --- | --- | --- | --- |
| +0x140 | 0x15550f0 | location and effective second flag | 300 s and 1 s gates at −56 and −32, pending count at −8 |
| +0x120 | 0x1554750 | location | first text at −64, count at −40, first and last samples at −32 and −20, ignore byte at −8 |
| +0x160 | 0x1554dc0 | location | first text at −56, count at −32, first and last samples at −24 and −12 |

* 0x15449ed sets SIL to 1. Only a zero first flag reaches the second input
  load. The [repeat checks](../RE-001-node115-critical-message-repeat-throttle/)
  at 0x1509d7d and 0x1509d94 precede formatting. Two failures skip the
  remaining tables. Short success takes the pending count even when zero.
* 0x1509e17 and 0x1509e7d identify the two format strings. The
  [rule check](../RE-001-node115-critical-message-repeat-throttle/ignore-match/)
  sees the timestamped message at 0x1509f76. Both statistics tables use the
  earlier text, including the label. Insertion copies that text and the
  initial sample. Subsequent hits retain them.
* At 0x1509fa4 the first flag XOR 1 indexes the totals at +0x180 and
  +0x188. Increment and conditional move saturate at the unsigned maximum.
  The 88-byte bucket gets the ignore byte, saturating count and latest
  sample at 0x150a18f. Ignored events count here.
* At 0x150a1b8 the inverted first flag OR the ignore byte skips the lazy
  configuration read when nonzero. The ready path and the path through
  0x5c87d50 bound the tag at 18 before the bit test against 0x4e221.
  Tags 0, 5, 9, 13, 14, 15 and 18 reach the 80-byte bucket. Its count
  saturates independently at 0x150a369. The AWS name interpretation follows
  the [selector analysis](../RE-015-node115-constants-lazy-selectors/critical-location/).
* 0x150a399 tests the saved ignore byte after accounting. A match
  [rearms the chosen gate](../RE-001-node115-critical-message-repeat-throttle/downstream/)
  and restores a short drain. An unmatched short success reports that
  drain. Long success tests +0x191 before +0x190. The first branch
  loads 5.0 before two calls and an unreachable instruction. The enabled
  production path reports at 0x150a577, [polls the tracker](../RE-001-node115-critical-message-repeat-throttle/ignore-refresh/)
  at 0x150a5cc, then uses the saved effective flag for +0xf0 or +0x108.
  An absent string and a present empty string take different branches.

## Reconstructed behavior and limits

[CriticalHandler](../../../src/node115-base/src/critical_handler.rs)
composes the existing repeat logic with these statistics and decisions.
Names and types are inferred. The caller supplies the lock, configuration,
rule matcher, tracker and diagnostic sink. The interface returns delivery
data or a five-second crash request. It sends nothing and never terminates
the process. The tests exercise the normal paths, including an ignore
change on reload and distinct initial text for each table. Allocator
failure, unwinding, the sink's own timestamp, runtime configuration and
real delivery remain outside this comparison.

[The trace](trace.txt.xz) contains the raw Rust probe output for 256 tags,
eight flag combinations, four timer histories and five settings. Each row
gives tag, bits, history, settings, callbacks, result, both totals, site
count, last match and selected count. Callbacks are m for match, c for
configuration, p for production report, r for tracker poll and d followed
by a drain count. The replay projects the observed branches under those
synthetic inputs. This is a static expectation check, without a target
runtime trace.

The production tables use the standard hasher. A separate [typed probe](typed.rs)
uses the locked rustc-hash 2.1.0. For each key and value type the object
relocations connect the entry wrapper and the corresponding try_reserve
wrapper to the same reserve helper. [Object records](records.json) retain
the raw code, relocations and unwind data. Only the two GOTPCREL fields
per entry are placed, using bcmp and the observed reserve slot. All 2,474
bytes and all six compared unwind fields agree. No other code bytes are
masked. This corroborates the layouts. It leaves the reserve bodies and
the production hasher outside that match. These entries already have
coverage and receive no additional credit.

The same file preserves the separate compiled handler, state and throttle
bodies of 1,057, 1,781 and 420 bytes. None matches the 4,485-byte target.
Their lengths cannot be combined into an identity result. The Foundation
identity gate stays open.

## Evidence

- Change types: non-ui
- Test results: [Offline checks](offline.log) on the base above plus this change. Both crate suites passed. The repository verification stopped at an unrelated EVM RPC packet digest.
- Proof of change: [Rust tests](../../../src/node115-base/tests/critical_handler.rs) and [corruption controls](../../../tests/test_foundation_critical_handler_115.py) cover the new accounting, table selection and output decisions.
- Runtime logs: [Offline output](offline.log), [static observations](observed.json), [positive and negative objects](records.json) and [Rust probe output](trace.txt.xz).

Run from the repository root with the pinned offline dependencies available.

```sh
packet=research/work-items/RE-001-i3906-critical-handler-accounting
out=$(mktemp -d)
export CARGO_TARGET_DIR="$out/base"
make doctor
make reproduce
make verify
bash "$packet/build.sh" "$out/second"
python3 -B "$packet/replay.py" --objects "$out/second"
python3 -B "$packet/replay.py"
python3 -B -m unittest -v tests/test_foundation_critical_handler_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml -j4
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml -j4 --features tokio-supervision
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```
