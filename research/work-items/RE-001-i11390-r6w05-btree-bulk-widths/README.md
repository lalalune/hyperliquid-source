# RE-001 / #11390 / #3929: operand widths at 0x1cfc450

Component: foundation / Rust alloc BTree monomorphization. Static observations
and bounded negative compilation results; no reconstruction or gate claim.
Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9228a69fadf2d3badc918016d2f1c26ffce01662`. Final fetched main:
`9c21f0823fa90faa4e4fbad45ffc54163eabf59c`; target, provenance and the two seed
records below were unchanged between those commits. The new packet path was
absent from fetched main. Prior branch and commits were preserved.

## Bounded question and prior work

Does the issue's 3,539-byte “insert and split” lead yield ordinary insert/split
code when key/value widths are measured from operands? Which differences
separate its four siblings?

Read-only leads were `RE-001-node115-residual-twin-classes/twin-classes.json`
and `RE-002-node115-sysroot-residual-census/residual-verdicts.json`. The latter
already classifies this as `bt_bulk_push`, and records unsuccessful, much
broader nested-value and codegen-context probes. This packet does not claim to
discover that classification or supersede those probes. It provides a small
independent operand replay, checks each sibling's direct changed referents,
and preserves a five-layout negative control grid. No shared registry changed.

## Observations from the authenticated target

All coordinates are ELF virtual addresses. Actual `.eh_frame` FDE records
cover `[0x1cfc450,0x1cfd223)` and the three equal-length ranges starting at
`0x1d3caf0`, `0x4cccd80`, and `0x4d12930`. Each decodes completely into
instructions. FDE membership does not prove an exhaustive source function map.
`operands.tsv` retains selected instruction bytes; `measurements.json` retains
full-body hashes, every normalization field, calls and changed referents.

- Leaf insertion tests the 16-bit count at `+0x42a` against 11, increments it,
  and writes at the previous count. At `0x1cfc9b0` the key index shifts by 5;
  two 16-byte writes target `+0x2c0` and `+0x2d0`. Thus key stride is 32.
- At `0x1cfc9d5` the value index shifts by 6. Writes cover offsets 0, 8, 24,
  40 and 56, totaling 64 bytes. The internal insertion repeats both strides
  at `0x1cfcba1` and `0x1cfcbc8`.
- Capacity is 11. Values occupy `[0,0x2c0)`, keys `[0x2c0,0x420)`;
  parent pointer is at `0x420`, parent edge index at `0x428`, count at
  `0x42a`, and child edges at `0x430`. Allocation requests are `0x430`
  and `0x490`, the latter adding twelve 8-byte edges.
- A full leaf causes a walk through parents at `0x1cfca30`, construction of
  an empty right-side subtree and appending a separator/edge to a nonfull
  ancestor. The tail descends the right border and restores a child count
  to five by moving from its left sibling. This supports bulk append/build
  plus border repair; it does not show the ordinary median-split algorithm.
- Input advances by `0x60` at `0x1cfc5f2`, consistent with a 32+64-byte pair.
  The `imul ... 0x68` at `0x1cfc7bd` is in cleanup of a nested value, not
  the outer key or value stride. SIMD equality compares 32 key bytes.
  `0x8000000000000001` and related sentinels occur in iterator/value state;
  arrays of integers do not reproduce this state or its drop behavior.

The interpretation of these regions as keys/values and bulk construction is
supported by the surrounding comparisons, iterator consumption and tree
writes, plus the prior record. The source-level value type remains unresolved.

## Sibling comparison

Each body has 36 four-byte external control-flow or RIP-memory displacement
fields masked (144 bytes). No layout constants, local branches or other bytes
are masked. The 3,395 unmasked bytes are identical across all four ranges.
The stored normalized vectors, including zeroed fields, are equal in all
3,539 positions. This is target-to-target evidence, not compiled-source credit.

| Sibling start | Raw equal bytes against 0x1cfc450 / 3,539 |
| --- | ---: |
| 0x1cfc450 | 3,539 |
| 0x1d3caf0 | 3,431 |
| 0x4cccd80 | 3,405 |
| 0x4d12930 | 3,406 |

The near sibling differs in only one referent: the final cleanup call goes
from `0x1c5d3b0` to `0x1c5c640`, both 91-byte FDEs. The far siblings change
seven direct-call sites (six distinct helpers), plus six data referents.
Every changed direct callee has equal FDE length and equal normalized bytes;
none is raw equal. Full addresses, hashes and each helper's own masked fields
are recorded. This is a one-level check: deeper referents and the six changed
data objects are deliberately still unresolved. The two register-indirect
calls per body are recorded, not assigned an unverified callee identity.

## Independent compilation and comparison

`probe.rs` is MIT-authored code calling published std operations. It tests
`Vec<(K,V)>::into_iter().collect::<BTreeMap<_,_>>()`, `insert`, and `split_off`.
The grid uses `[u8; K]` keys and `[u64; V/8]` values:

| Key/value bytes | collect wrapper | insert wrapper | split wrapper |
| --- | ---: | ---: | ---: |
| 24/64 | 2,589 | 3,727 | 3,052 |
| 32/56 | 2,605 | 3,718 | 3,068 |
| 32/64 | 2,563 | 3,819 | 3,036 |
| 32/72 | 2,749 | 3,906 | 3,180 |
| 40/64 | 2,588 | 4,155 | 3,116 |

All 15 wrapper extents differ from 3,539. No aligned-byte score, normalized
source match or implementation credit is assigned. Wrappers may inline or
outline different portions than the target; their lengths are a bounded
negative result, not evidence ruling out std bulk_push. In particular this
is an optimized one-CGU object probe, **not** a post-ThinLTO comparison with
the node's allocator and crate context. Repeated compilation/replay reproduced
the recorded function-body hashes. No Cargo graph, third-party dependency,
or copied inferred implementation was introduced.

## Reproduce and checks

From repository root on Linux x86-64, with the target and installed tools:

```sh
python3 research/work-items/RE-001-i11390-r6w05-btree-bulk-widths/replay.py
```

The default replay verifies the full target digest, re-parses FDEs, decodes
ranges, recomputes masks and changed-helper comparisons, rebuilds the probe,
checks all recorded outputs and rejects four shift-immediate mutations plus
a truncated final instruction. It never executes target or probe. Build output
is `work/r6w05/probe.o`; compilation is serial. `--write` regenerates the two
measurement files and is not needed for verification.

Exact compiler command (also invoked by replay):

```sh
rustc --crate-name width_probe --crate-type lib --edition=2021 --emit=obj \
  -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 \
  research/work-items/RE-001-i11390-r6w05-btree-bulk-widths/probe.rs \
  -o work/r6w05/probe.o
```

Tools: rustc 1.95.0 (`59807616e1fa2540724bfbac14d7976d7e4a3860`),
LLVM 22.1.2; Python 3.12.3; Capstone 5.0.7; pyelftools 0.33;
GNU binutils 2.42. Capstone uses x86-64/detail mode. Inspection used
`objdump -d -Mintel --start-address=0x1cfc450 --stop-address=0x1cfd223`
on `artifacts/node/115/hl-node`, with narrower excerpts as needed.

`make doctor verify`, `make reproduce`, and default replay passed. Compact
original output is in `checks.log`; verbose logs stay under ignored `work/`.
Coordinator owns full-suite/catalogue checks. No target runtime checks were
run. No whole-node or full-scope RE-001 acceptance claim is made.

## Remaining gap and next step

Widths alone are insufficient. The next comparison needs the 64-byte nested
value's niche/drop representation and the appropriate bulk_push/iterator
inlining context, with the already-recorded prior failed probes respected.
Then compare the actual post-ThinLTO bulk_push body, resolve its helper/data
closure and verify all four siblings without assuming masked equality proves
that closure. This packet supplies neither an exact source body nor a closed
ABI, data, relocation, vtable or whole-ELF proof.
