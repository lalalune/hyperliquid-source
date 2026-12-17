# RE-006 i3915 — narrow start and detail writer in one Rust object

Orderbook Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 878d5410d1cb4553c53cea4f083118f2da4e475c.

## Reproduce from repository root

```bash
set -e
j=research/work-items/RE-006-node115-twap-advance-source/start-narrow-joined
w=work/i3915nj
bash "$j/run.sh" "$w"
for f in trace.log bodies.json; do cmp "$j/$f" "$w/$f"; done
sha256sum --quiet -c "$j/MANIFEST.sha256"
```

Python assertions enabled. rustc 1.95.0 edition 2021 -O checked overflow
one codegen unit, two identical objects. Keep the same work path for
panic locations. Cargo release offline locked for the logical tracker.
The test log includes variable timings. Static target analysis only.

## Evidence

Change types: non-ui

Proof of change: start-stores used an external description provider.
join.py builds the independent caller with narrow-writer, using the
wrapping calendar and offset contracts from start-wide-joined with a
696-byte event. The writer reads initialized fields of the order at
rsp+32. The result at rsp+152 is event +8. The event release provider
assumes ownership of the detail once. The general writer remains callable
for nonzero fills via view. The order reinterpretation requires the
asserted layout and valid input references.

Runtime logs: trace.log includes full FDEs, raw instructions, compiler
relocations and symbol. At VA 0x5a109c2 the direct call e8992177ff
reaches 0x5182b60. The actual local writer symbol has section offset
zero. The caller's PLT32 field at +339 with addend -4 reproduces the
observed displacement given those placements. Wrong layout, zero
addend and 40 bit flips fail. No binary edits.

Test results: tests.log records 15 tracker tests and three joined tests
including the prior calendar controls. cases.rs compares to detail.rs
and the branch conditions at 0x5182cd3, 0x5182d03 and 0x5182e35.
1024 attempts combine four asset IDs, four decimal counts, four totals,
two prices and eight durations. 192 valid named events and 96 missing
zero-quantity zero-price events. 736 caught failures leave enqueue count,
last quantity and event count intact at each step. 64 precision unwinds
and 192 event drops free 256 names. The model reports typed errors.
The compiled writer panics. Heap and map providers check arguments and
track effects only, without reconstructing their native storage here.

## Comparison limits

bodies.json retains compiler-only hex and full source and target digests.
Both compiler sections equal their prior standalone bytes. Caller at
0x5a10870..0x5a10b05 has 626/661 equal positions, all 621 positions
outside the ten four-byte relocation fields match. This strengthens the
prior placement candidate without adding coverage. The writer has 1095
bytes versus 1202 at 0x5182b60..0x5183012, no aligned comparison.
No gate or linked equivalence. Next isolate the repeated group and row
checks before price scaling and the missing-quantity cold branch.
