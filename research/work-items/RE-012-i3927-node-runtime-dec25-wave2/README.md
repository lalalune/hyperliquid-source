# RE-012 #3927, dec25 wave 2: step time sampler, numeric key (1 FDE, 2,129 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x5b298d0` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party (location `node/src/group_and_seq_sampler.rs:169:10`).
- **Build condition:** 5 codegen units, and unrelated code that gives two modules enough size to stay units of their own. See below.
- `0x5b2a130`, the copy for the step enum, is in the harness and is **not** claimed: it has the right size (2,353 B), but the loop
  for the smallest row branches where the node uses conditional moves.

Earlier packets read parts of this function without a code match:
[gates](../RE-001-node115-group-sampler-gates/), [state](../RE-008-block-step-sampler-state-115/),
[items](../RE-008-block-step-sampler-items-115/) and [report](../RE-008-block-step-sampler-report-115/).

## Observed

1. The seconds since the stored instant are computed (0 if infinite), and the instant is set to now.
2. The observer of the key is looked up or made, and records the seconds with count 1.
3. If the 15 second gate of the state is open, the observers are grouped by their day: day to list of (day sum, key).
4. With 3 or more days the days are collected into a vector, which is dropped. With 2 or more days and at least 6 minutes after
   midnight UTC they are collected and dropped again.
5. The groups are consumed. In the step copy, code is left that finds the smallest (day sum, key) of each group; its result is unused.

## What the bytes required

| Source form | Effect |
| --- | --- |
| `next` of the map iterator has no `#[inline]` | the tree iterator is reached through an imported function. ThinLTO's import limit is lower there, so it stays a call |
| Tree map and navigation code in one unit, sampler and `L1Map` code in others | the tree iterators take the node's sizes (551 and 534 B), and `entry` and `or_insert_with` stay calls |
| The clock, gate and report are one separate method | the two iterators of the reports get their own stack slots, shared with earlier values |
| The groups are consumed by value, row by row | exit block and end test of the last loop |
| `iter` has `#[inline]`, `keys` has not | register use of the iterators, and the place of one load |
| The key types and callers are in the library crate | `RawVec::grow_one` is called through the GOT |

Measured on this source: 4, 5 and 8 units give 2,129 B; 2 units 2,403; 3 units 2,079; 6, 10 and 16 units 2,627. Without the extra
code it is 6,511 B at 5 units and 2,627 at 16. No LLVM option is needed.

## Inferred, not established

- The unit count and the extra code (`weight`) are ways to get the unit layout. They say nothing about the node's own setting.
- What the days and the smallest rows were for. Nothing uses them in the node.
- All names except the source path. Each source form above is one that gives the bytes, not the only possible one.
- The callees are stand-ins and are not credited here. The observer has only the size and the two fields that are read here.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands on an FDE
start or in the PLT, that referents and destinations correspond one to one, every named destination, the source location and the
four floating point constants. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires the committed
body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural corruptions.
`offline.log` has the output. `harness/Cargo.lock` has no registry entry.
