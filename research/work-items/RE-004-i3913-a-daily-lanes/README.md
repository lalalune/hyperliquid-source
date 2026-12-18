# RE-004 #3913 · Daily two-lane volume lookup

Component `fees`, Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b2e0fbe83da214435193396931804cbf71e77480`.
ELF VA 0x3674670..0x3674a39. The fee inventory had no comparison for this
969-byte FDE. **Unmatched**. No window, placement, normalization or gate credit.

## Evidence

The two calls at 0x2beb26a and 0x2beb469 lead to the rolling volume reader.
The tree path looks up a packed date and a pair of u64 values. The ring path
uses the search at 0x4551c20 and bounds-checks the index before wrapping it
by capacity. Its row stride is 24. A missing date contributes nothing.
Even an empty tree subtracts each day through the date helper. The date panic
at 0x3674a20 therefore remains reachable. Each hit adds the first lane and
then the second, with separate overflow reports. See the prior static
RE-004-node115-fee-tier-selection-115 packet for the call graph and lane inference.

src/node115-fees/src/daily_lanes.rs adds the sorted ring and tree projection.
The dates and addition are callbacks. The comparison harness supplies vendored
chrono 0.4.38 subtraction and reporting saturating addition. The external
overflow reporter is an unresolved boundary. No runtime behavior is claimed
for it. Storage promotion, invalid deque ordering and ownership remain open.

candidate.bin comes directly from the Rust object. Two builds agree on
768/969 raw bytes against the target. records.json retains all differences,
compiler fields and target references separately. The tree lookup at offset
0xf9 compares against -1 in the target and tests for zero in the build,
with reversed branch sense. The second overflow path shares a register
move with the success path in the build. The empty-tree date relocation
lands at offset 0x234 instead of 0x237. These are code differences and
cannot be treated as relocation noise. The next question is which BTreeMap
lookup and inlining context explains the branch choice.

## Reproduce

From the repository root with Python 3, pyelftools 0.33, rustc 1.95.0
(59807616e) and cached Cargo.lock packages, use the following commands.
The harness uses edition 2021, opt-level 3, ThinLTO, checked overflow,
16 codegen units, tikv-jemallocator 0.6.0 and -C save-temps. Only the
independent Rust tests execute. No captured code runs.

```sh
p=research/work-items/RE-004-i3913-a-daily-lanes
python3 -B "$p/verify.py" --build
python3 -B -m unittest -v tests/test_fees_a_daily_lanes_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml
```

The Rust controls cover an actually split ring, the first and last eligible
dates, excluded dates, lane order, saturation and empty storage. Python
checks a changed body, missing field and truncated extent.
