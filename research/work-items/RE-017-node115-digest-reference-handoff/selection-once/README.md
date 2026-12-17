# RE-009 #3923 abci selection forces the shared cell before insertion

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 951dea18f3f1ba728999f8e21f5c66cf04aeee66. Static ELF VAs.

## Evidence

Change types: non-ui
Proof of change: before.log shows cargo test --offline --locked --test once
in an archive of the base handoff crate with only tests/once.rs added.
timer.rs now exposes apply_selected_lazy to supply the shared force
operation while retaining no_std. The existing method assumes a warm cell.
Test results: both profiles passed 47 tests each and both Clippy runs
passed. All four comparison lines (105 two-pass, upsert, producer and
the locate JSON) reproduced producer-retention/offline.log exactly,
including the 286 vs 284 byte negative.
Runtime logs: offline Rust only. From repository root run

    p=research/work-items/RE-017-node115-digest-reference-handoff
    python3 -B "$p/selection-once/verify.py"
    bash "$p/recheck-replay/check.sh"

static.log retains focused instructions, FDE bounds, relative relocations,
compiler version and object comparison. replay.log selects versions,
test results, profile completions and comparison lines. Temporary archive
prefix stripped from before.log. No captured execution.

## Implementation and comparison

At 0x5afa4a0 the unsigned maximum is already stored. The nonzero
0x64f01d8 edge forces the same cell identified by RE-005-node115-lu-lazylock-value.
0x5afa549 takes 0x64f01c0 and 0x5afa570 supplies 0x63fe250.
0x5c87e44 uses vtable +32, resolving to 0x1568980. This checks
poison before the indirect initializer and writes 24 bytes on success.
The initializer pointer resolves to 0x1568de0. The normal jump
0x5afa584 rejoins before 0x4dbe1e0. Empty batches bypass initialization.
A Rust LazyLock in tests exercises cold, warm and poisoned passes,
checking pending storage, match word, history and watermark after each.
Local validation rejection rolls back the watermark only. External
initialization effects persist. Panic tests check Rust ordering only.

Two rustc -O object builds of force.rs agree. The [u64;3] value is
opaque. The full 78-byte std closure differs at all 12 displacement
bytes defined by three object relocations. All 66 remaining positions
match and reject individual bit flips. No linker or location-data
identity claim. Already covered by node115-btree-once-w12-1568980.
No registration or gate requested. Initializer contents, native unwinding,
contention and caller byte equivalence remain open. Next check the
single selection result at 0x5afab98 through its own suffix helper.
