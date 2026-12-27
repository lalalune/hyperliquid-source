# RE-007 · #3920 · DEX vote step at 0x2beecd0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `3a2ab957b183a2955a8848616ff36a956d078d9c`.
ELF VAs [0x2beecd0, 0x2bef496), file [0x2bedcd0, 0x2bee496).
One complete 1,990-byte FDE. All 26 fields placed, including the ten
disputed calls to eight distinct helpers. No masks. No gate or ownership change.

| Input for this interval | Raw equal | Unequal |
|---|---:|---:|
| Unlinked Rust object | 1,895 | 95 |
| Registered copy | 1,944 | 46 |
| Independent placement | 1,990 | 0 |

At the reference revision, `research/byte-windows/exact-copies-differing-callees.json`
uses `node115-dcopy-2beecd0` from
[exact-copy registration](../RE-001-node115-exact-copy-registration/differing.json)
record 1750. It filled 13 fields. Besides ten different calls, two equivalent
tables and an equivalent error destructor still needed different addresses.
The peer's [shard](../../byte-windows/fp-abci-3923-dec24-vote-step.json)
already uses placed bytes. Neither registered body supplies this result.
The [recording study](../RE-009-i3923-abci-dec25-vote-step-recording/README.md)
left this third copy open. The [tracker loop](../RE-010-i3919-exchange-tracker-loop/README.md)
and [validator outcome](../RE-010-i3919-exchange-validator-outcomes/README.md)
studies observed several calls here. The new test predicts their destinations
with this entire function unavailable.

## Reproduce

From the repository root with Python 3.12.14 and Capstone 5.0.7, x86-64 Intel mode.

```sh
p=research/work-items/RE-007-node115-dex-twin-dec27
python3 -B "$p/verify.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

For an isolated packet, append `--root /absolute/path/to/checkout` to the Python
command. Add `--emit` to regenerate the binary, JSON, log and manifest beside the
script. Default replay compares all four byte for byte. Static only, no compilation
or captured execution. The original [vote_step](../RE-009-i3923-abci-dec24-vote-step/probe/lib.rs)
packet reports two identical offline rustc 1.95.0 builds, release opt 3, overflow
checks, ThinLTO, 16 codegen units, PIE. Its `bodies.bin` at offset zero
(`f2ef4601ac92eec9c9c7509d9f2d4a580f45280934d49d4ae4a6281fd055b9be`)
and `records.json` object relocations supply every source byte and field.
`INPUT` pins all seven prior manifests. Only unlinked slices, object metadata,
arm offsets and LSDA enter the prediction. Prior observed destinations are
excluded. The old partially placed binary is read after assembly for comparison.

## Independent witnesses

The verifier checks 135,313 header rows against actual FDE PCs and lengths.
It passes two disjoint text slices around the missing function to the predictor.
It searches equal-length FDEs for the supporting compiler objects, requiring
exact fixed bytes and typed references at actual compiler sites. Direct caller
searches validate E8 hits on decoded instruction boundaries. Helper matches
serve as observations, with no new helper byte credit. All offsets below are hex.
Call offsets name instructions, while field offsets name their first operand byte.

* `0x28cd7a0` calls this step four times and also calls its single-step setter
  `0x2bf2a60`. Among the two [owned handlers](../RE-010-i3924-ad23-l1vote/l1vote.rs)
  matching the lower-layout object, only `0x2bef7b0` applies via a function
  calling that parent twice. Its entry `0x285c300` shares dispatcher `0x2bdbaa0`
  with the [deposit processor](../RE-010-node115-deposit-vote-entry/vote.rs)
  and both tracker entries. The owned handler's two tables begin immediately
  after the step tables, an additional observation outside the selection rule.

| Field(s) | Predicted destination | Disjoint evidence |
|---|---|---|
| +18c | 0x2c00e90 | Deposit +202 and batch +290 agree |
| +1d9 | 0x2760230 | State +3d98 via 0x283ad10 and 0x27606d0 reaches height helper 0x27605d0 |
| +1f9 | 0x2760380 | State +3e50 via 0x294fdd0 and 0x2760bc0 reaches 0x27604d0 |
| +335 | 0x23489f0 | Only readiness-pair caller with the setter collector's iterator and reserve calls |
| +577 | 0x2ce2ce0 | Owned +135 and +50b clone the operation |
| +66b | 0x2913750 | Owned +5ac applies, returning through the four-step parent |
| +6fb, +77f | 0x2ca1930 | Owned +628 and +658 destroy the vote |
| +734, +789 | 0x2823850 | Both iterator drop calls reach 0x2783150 with the central cleanup graph |

* The two [compiled loops](../RE-010-i3919-exchange-tracker-loop/tracker.rs)
  share code shape. Follow each dispatch entry's tracker LEA through the saved
  RSI argument to the height call. Exactly one loop calls that same helper at +d4.
* The [compiled closure](../RE-009-i3923-abci-dec25-vote-collector/README.md)
  calls 0x3688520 and 0x3d9bd70. Only the closure and the predicted collector
  call both. The latter repeats the pair twice, uses next 0x262ec80 three times
  and reserve 0x231e050 once, compares time at +70/+74/+78, sets done at +7c
  and copies 176 bytes on both paths. This identifies an inlined path by inference.
* The [IntoIter object](../RE-001-node115-foundation-vec-drop-variants/bodies.json)
  for 176-byte elements, field zero, matches three FDEs. As in the timed peer,
  require a six-arm element destructor and two shared twice-called functions
  downstream of its tail jump and the standalone vote drop. Only 0x2823850
  qualifies. The common calls are 0x230ff80 and 0x2312ce0. The peer iterator
  shares neither, and 0x2825260 fails the six-arm test.
* For +6ee, 0x2bf00f0 calls the parent and clone, and shares one twice-used
  parent callee of the peer error-drop size, 0x2c94f00. The eleven compiled
  arms uniquely locate tables 0x60a4f4 and 0x60a504. The other 13 fields
  agree across disjoint peers 0x54cae80 and 0x54ca6b0. Check GOT relocations,
  the unwind PLT import and 64 LSDA bytes at 0x26bc90 separately.

## Falsification and limits

[records.json](records.json) records signed `S + addend - P`, where P is the field
VA. The second PC32 addend is +12. Both tables share S. CPU destinations use
`P + 4 + disp32`. [offline.log](offline.log) retains exact diverging bytes and
the rejected peer operands. Swapping external height edges changes exactly the
two tracker predictions. A second qualifying iterator forces ambiguity rejection.
Every field has a wrong-target control. Reusing all peer destinations misses
48 bytes. The prior copy's 46 misses remain recorded.

These rules were developed with knowledge of published observations. Uniqueness
is conditional on the stated object, layout and call-graph tests in this image.
This does not establish the original linker map, concrete Rust types, full
helper implementations or behavior. A next test would independently compile
the 1,063-byte collector with the readiness closure inlined.
