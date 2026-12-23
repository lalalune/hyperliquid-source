# RE-009 #3923 ABCI history split at height two

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 064bf01124a451e757d67906794a225ac110e920. Independent MIT Rust in
src/node115-abci/src/apply_block_115.rs and tests/apply_block_emulation_115.rs
in the same crate. Existing dependencies and lockfile. Offline synthetic rows only.

## Evidence

Change types: non-ui

Proof of change: The base returned None even for a 144-row height-two
input cut before the first row. The new test failed there before the change.
The new implementation checks both lengths before mutation. It preserves
the fallback when either result needs more topology, including the case
where the other side could be handled independently.

Observations in target.log use ELF VAs. The trace replays the adjacent
shallow-tree-split FDE and call checks, including calls from 0x4de4ab7
and 0x4de5b22 to 0x4ca3ca0. Both split border repairs merge through 11
keys or redistribute toward six when the edge has five or fewer.
The insertion FDE [0x4c5f1b0,0x4c5fda6) supplies independent layout evidence.
0x4c5f55b reads the parent count at +0x1c2 and 0x4c5f563 tests against
11. The full branch selects pivots 4, 5, 5, 6 for incoming slots below
5, at 5, at 6, above 6. With one promoted separator and one insertion
these leave five and six keys in either order. Child links start at
+0x1c8 with room for 12 pointers in 0x228 bytes. See also
RE-009-node115-root-history-internal-reparent. This is corroborating
layout evidence, not a call from the split to insertion.

Inference for valid trees with 5..11 keys per non-root node and at
least one root key after collapse. Height two requires at least
1 + 2*(5 + 6*5) = 71 rows. Height one holds at most 11 + 12*11 = 143.
No new level is added by split. Thus 32..70 must be height one and
144 or more must stay at height two for this input class. Below 32
the existing demotion applies. 71..143 is conservatively unresolved.

Test results: checks.log records base failure, debug and release tests
and tool versions. The new test covers 1,048 cuts. differential.rs
compares both sides and drain counts against rustc 1.95.0 BTreeMap
splits for three insertion orders over the same sizes. A below-minimum
probe compares once per visited node under this library's linear search.
Its comparison count minus one observes height without private field access.
1,578 of 3,144 trials resolved and agreed, 1,566 deferred without mutation.
Both output heights occurred for sizes 84 through 111 in this sample.
The reference is a local library experiment, not captured execution.

Runtime logs: controls.log tests incorrectly accepting 71 and incorrectly
collapsing 144 in separate isolated builds. checks.log retains repository
check outcomes. No compiled identity comparison, masks, registration
or gate requested. No unwind, corrupt tree or allocator failure claims.
Next recover edge occupancy for the unresolved range before committing
to a height there. Exact internal topology and full replay remain open.

## Reproduce

Run from the repository root at this revision.

```sh
p=research/work-items/RE-009-i3923-apply-block-emulation-115/height-two-split
bash "$p/replay.sh"
bash "$p/controls.sh"
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --release --test apply_block_emulation_115
make verify
make catalogue-check
```

For the base failure use the new integration test on the stated base
with the debug command above plus --test apply_block_emulation_115 height_two_partitions.
