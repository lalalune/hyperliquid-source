# RE-001 #3906 and RE-002 #11364 · Ordered map ranges and splits

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree dd756259d00. Static analysis with offline Rust builds.
No node or visor execution. This change has no UI.

## What distinguishes the repeated functions?

The [plan](plan.tsv) identifies 24 direct call sites, 16 target starts
and the destinations of 240 relocation fields in instruction order.
[Replay](replay.py) decodes the caller from its FDE start through the
call instruction. For each callee it checks the inventory bounds, a
whole compiler symbol, the linked body after placement and all six
[unwind comparator](../../../tools/unwind_compare_115.py) fields.
The [ledger](results.tsv) adds 16 exact records for already registered code.

| Rust probe | Target starts | Bytes per function |
|---|---|---|
| [Inclusive address prefix](../RE-001-foundation-range-2dbda10/) | 0x2dbda10, 0x4dce210 | 269 |
| [History and gossip ranges](../RE-001-node115-history-range-4dce320/) | 0x4dce320, 0x4dce480, 0x4dce7b0 | 352, 247, 247 |
| [Tracker splits](../RE-001-node115-residual-tracker-splits/) | 0x2dd0650, 0x2dd1180, 0x2dd1680, 0x4de4560, 0x4de55d0 | 1,276 |
| [Outlined history splits](../RE-009-node115-abci-history-split-off/) | 0x2dd1b80, 0x4de5ad0 | 1,333, 1,390 |
| [Inlined search](../RE-009-node115-abci-history-split-search/) and [second copy](../RE-009-node115-i3923-step2-a/) | 0x2dd0b50, 0x4de4a60 | 1,582, 1,594 |
| [U256 splits](../RE-001-node115-foundation-split-off-u256/) | 0x2dd20c0, 0x4de50a0 | 1,318 |

The five ranges cover 1,384 bytes and have no exception table. The
eleven splits cover 14,915 bytes and each has a 57-byte parsed exception
table. The two 247-byte readers have the same unwind fields yet differ in
three compiler bytes. The four 80-byte tracker row layouts share one
unplaced body. The two callers in the lower address group reach separate
collector and iterator cleanup functions. The second pair uses another
two sets of destinations. Substituting their placements fails. The 96-byte
tracker rows use a separate body of the same length.

## Compiler controls

The [records](records.json) include the emitted body, symbols, fields,
data references, parsed frame, and the beginning and end of each compiler
FDE followed by its section size. [Placements](placements.json) contains
the resulting body hashes. For nine addresses the control emitted identical
code and four additional trailing zero bytes in its call frame program.
Every such control ended its object section. No frame bytes were removed
or added to qualify a comparison.

* For 0x4dce7b0 the five-unit build with v0 symbol mangling puts the
  32-byte row specialization before the 64-byte one. The default build
  has the opposite order and matches the other two history functions.
* Rebuilding the two tracker probes with ten code generation units gives
  84-byte FDEs ending at section offset 336. The sixteen-unit controls
  give 88-byte FDEs ending at 248.
* The [retention driver](retain.rs) keeps the suffix of a split and
  instantiates the same method as the standalone 40-byte history probe.
  Its FDE ends at 364 in a 424-byte section. The original control ends
  at 368 in a 368-byte section.
* The [paired driver](probe.rs) instantiates the 256-bit and word-keyed
  splits together. The 256-bit split ends at 272 in a 360-byte section.
  The original single instance ends at 200 in a 200-byte section.

These builds show how the recorded frame bytes can arise. They do not
identify the original compiler partition or nominal row types. The tracker
and retention probes exercise layouts inferred from earlier call-site work.

## Placement and limits

Each operand is a four-byte field with addend −4. Replay places 109 PLT32
calls, 93 GOTPCREL calls and 38 PC32 data references. The target supplies
the addresses. The compiler supplies the bytes and relocation metadata.
Replay checks the resume stub, allocator and failure slots, the dynamic
memcpy import, the bounds message, the six location records and their
three source paths. All eleven data windows were already registered.
These checks do not establish the implementations of all called helpers.
There is no code or data coverage increment and no gate change.

From the repository root with Rust 1.95.0, the cached locked dependencies,
Capstone and the pinned target, run the following. The tracker build runs
the local base stub tests. The [offline log](offline.log) records build
results, fresh and saved object comparisons, and corruption controls.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-ranges
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_range_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
