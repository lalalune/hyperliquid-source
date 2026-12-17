# RE-002 #3929 · Alloy field dispatch in node #115

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can independently locating jump tables recover the remaining Alloy Header
and Withdrawal identifier visitors? All addresses are ELF VAs. Foundation
is the research allocation. All eleven rows count as vendored-crates.

## Evidence

Change types: non-ui

Proof of change: Search every aligned .rodata word for a first case leading
into a complete .text FDE of the compiler section length. Reconstruct the
remaining signed PC32 table entries from compiler addends. Each entry at
offset i within its table predicts function VA + addend − i − table VA.
The three successive dispatches inside Header visit_bytes have separate
bases at section offsets 0, 68 and 132. All 262 entries agree. The plan
reads no target code, prior table addresses or target case destinations.

| Compiler visitor | FDE starts | Table section bases in the same order | Length each |
|---|---|---|---:|
| Withdrawal visit_bytes | 0x18282d0, 0x2fae150, 0x4801680 | 0x4ab654, 0x654730, 0x7f1514 | 292 |
| Header visit_bytes | 0x22e0b30, 0x433aa60, 0x5ae7c40 | 0x5e99dc, 0x7c9a7c, 0x93cdcc | 2,731 |
| Header visit_str archive build | 0x22e15e0, 0x433b900, 0x5ae86f0 | 0x5e9aa0, 0x7c9b84, 0x93ce90 | 1,004 |
| Header visit_str wave 2 | 0x22e19d0, 0x433b510 | 0x5e9ae4, 0x7c9b40 | 1,004 |

For visit_str use the unique aligned 16-byte transactionsRoot constant
as an anchor. Predict the other four vectors by requiring a unique
16-byte aligned match within 32 KiB. This pool locality rule is a
hypothesis tested by the resulting instruction bytes. The wave 2 variant
has the same field layout. Test both compiler sections against every
matching 17-entry dispatch. The rejected alternatives each differ in 23
bytes outside the relocation fields. Dispatch geometry alone would have
accepted both variants.

Write S + A − P into 42 compiler zero fields before comparison. The
four new visit_bytes FDEs add 6,046 compared and equal positions. The
seven previously registered visitors rise from 7,967 to 8,043 equal
positions. Preserve those prior candidates. All 14,089 placed bytes match
without masking. Every +8 displacement control fails. Tests also cover
duplicate vector and dispatch candidates, truncation, mutations of all
49 Header byte-dispatch entries and opcode corruption.

## Offline replay

Test results: Run at the repository root on Linux x86-64, Python 3.12.3.
Source baseline c315f41a4 uses the pinned rustc 1.95.0 ThinLTO builds of alloy-consensus and
alloy-eips 2.1.1 (MIT OR Apache-2.0) from
[archive payloads](../RE-009-node115-archive-block-payloads/) and
[wave 2](../RE-002-node115-zforks-wave2-byte-matches/). See those packets
for Cargo locks, build settings and licenses. The local offline cache
lacked alloy-consensus for a fresh Cargo test. No Rust files changed.

```sh
p=research/work-items/RE-002-node115-deps-wave-alloy
python3 -B "$p/replay.py"
python3 -B -m unittest discover -s tests -p test_deps_wave_alloy_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

Runtime logs: [Offline comparisons and controls](offline.log).
[Record](comparison.json) retains all differences before and after placement,
rejected variants and compiler hashes. Use `--write` to regenerate the record
and placed compiler sections. No captured execution, whole-ELF equivalence
or gate changes. Matching these visitors does not identify the original
dependency revision uniquely. Next test the surrounding map readers for
the same two visitor variants.
