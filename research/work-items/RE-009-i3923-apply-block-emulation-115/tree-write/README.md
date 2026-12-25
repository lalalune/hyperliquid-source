# RE-009 #3923 ABCI tree history insertion before retention

Change types: non-ui

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d92a3662d0a897377e68c5131b215cbafa75dc09. Independent MIT Rust in
src/node115-abci/src/apply_block_115.rs and tests/apply_block_emulation_115.rs
in the same crate. Unchanged Cargo.lock and dependencies.

## Evidence

target.log records complete FDE hashes, selected ELF VA disassembly and
the entire common insertion body. Both writers test length against 51
after calling their respective map routines. The tree paths are
0x5a03fb8 -> 0x4dd45c0, 0x4dd49ba -> 0x51f32f0, 0x51f3338 -> 0x4c5f1b0
and 0x5a04708 -> 0x4dce8b0, 0x4dcecaa -> 0x51eff10, 0x51eff58 -> 0x4c5f1b0.
The unsigned comparison at 0x4dd4918 advances for greater keys, follows
the indexed child for absence and exchanges 32 bytes on equality at
0x4dd4953. This can terminate at an internal separator.

Inference for valid ordered unique rows and true initial leaf counts.
At 0x4c5f1d5 fewer than eleven keys permits a local increment. For a full
leaf, slots 0..4, 5, 6 and 7..11 select old pivots 4,5,5,6 respectively
and insert left,left,right,right. Count writes at 0x4c5f356, 0x4c5f3e2
and 0x4c5f4ce therefore yield [5,6], [6,5], [5,6], [6,5]. This agrees
with RE-009-node115-root-history-leaf-split. At 0x4c5f563 a parent with
eleven keys splits again. The back edge at 0x4c5f94a repeats the parent
test. Exhausting parents installs a new root and increments height at
0x4c5f9a8..0x4c5f9c7. At height one this happens on promotion into a
twelve-child root. At height two it requires twelve root children,
one with twelve leaves and eleven with at least six each (78 minimum).
When such growth is possible the adapter declines before any change.

## Implementation and comparison

Proof of change: previously only pruning could update the supplied shape.
write_tree_row now updates both rows and topology, including new maxima,
separator replacements and root growth. The integration test removes each
of twelve possible keys from the final leaf of a full height-one shape
then restores that key. It also checks 77 vs 78 leaves.
Test results and runtime logs: checks.log records synthetic offline tests.
differential.rs uses the adjacent leaf-occupancy search probes on an
independently constructed rustc BTreeMap, comparing old values, complete
descriptors and leaf counts at every key and vacant gap. controls.sh
mutates the slot-six distribution and ambiguous growth boundary separately.

## Reproduce

From the repository root on Linux x86-64:

```sh
d=research/work-items/RE-009-i3923-apply-block-emulation-115/tree-write
bash "$d/replay.sh"
bash "$d/controls.sh"
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --release --test apply_block_emulation_115
```

No captured execution, compiled comparison, masks, relocation closure,
registration or gate requested. Allocation, unwind, internal grouping,
flat writes and automatic application integration remain open. Next
connect insertion to the fiftieth-largest cutoff and retained layout.
