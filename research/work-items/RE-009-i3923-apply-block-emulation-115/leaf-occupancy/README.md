# RE-009 #3923 ABCI height-two history with known leaf occupancy

Change types: non-ui

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on ae426263c698f1fdc50e7723d6ae819865c853af. Independent MIT Rust in
src/node115-abci/src/apply_block_115.rs and tests/apply_block_emulation_115.rs
in that crate. Unchanged locked dependencies. Synthetic data, offline only.

## Evidence and reasoning

target.log retains the split and drain caller checks from shallow-tree-split,
FDE hashes, selected ranges and the complete merge FDE. Addresses are ELF VAs.
At 0x4ca3dad unsigned ja advances only past keys below the cutoff. The
two counts at +0x1c2 are updated at 0x4ca3de3/3deb. The descent takes child
r14 on the left and edge zero on the right. The path leaf can contribute
zero keys to either side. Between consecutive leaves in key order there
is exactly one internal key, including across root-child boundaries.

Inference using the 5..11 non-root occupancy established in height-two-split.
Count internal keys on each side before border repair. With a single root
child the root collapses (0x4ca3f40, 0x4ca40a0). With two, their counts plus
the root separator are exactly the side's internal key count. Below 12
both border paths call 0x4ca3140, which decrements parent occupancy at
0x4ca337a. Empty roots are removed at 0x4ca4050 and 0x4ca44c0. Otherwise
the root survives. With three or more children at least two are intact,
so at least 12 internal keys exist and one border merge cannot empty
the root. Later leaf repair does not revisit that root. Under 32 rows
the wrapper demotes to a ring regardless. This resolves height without
assuming any correspondence between the host map layout and the target.

## Implementation and comparison

Proof of change: split_known_shape still declines the two 167-row cases
at cuts 83 and 84. split_with_leaf_counts distinguishes 24 leaves of
six keys from 14 of eleven and rejects malformed totals without mutation.
Callers must provide the actual ordered counts. A plausible but incorrect
shape with the same total cannot be detected from the rows.

Test results: checks.log compares both descriptors and drain steps for
3,144 cuts including 1,566 previously deferred. differential.rs observes
rustc 1.95.0 BTreeMap before splitting by comparing exact and immediately
preceding missing searches. Only an internal match skips a descent.
It measures output height by probing below all keys. This depends on
linear search in this library and is independent of the row-count model.
Runtime logs: checks.log includes two isolated incorrect builds changing
the equality branch or merge threshold and a restored control.

## Reproduce

From repository root on Linux x86-64:

```sh
d=research/work-items/RE-009-i3923-apply-block-emulation-115/leaf-occupancy
bash "$d/replay.sh"
bash "$d/controls.sh"
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --release --test apply_block_emulation_115
make doctor
make verify
make catalogue-check
```

No target execution, compiled equivalence, masks, relocation or indirect
helper closure, registration or gate requested. Next recover the surviving
leaf counts for repeated pruning. Allocation, unwind and taller trees remain open.
