# RE-009 storage #3910 · Family collector capacity and ownership on unwind

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bfd5d120365bac9911e59cca1aece9918c6a0739. Independent MIT Rust in
src/node115-owned-db-open/family.rs with the existing lockfile.

## Evidence

Change types: non-ui

Proof of change: The earlier API borrowed a packed slice of 32-byte
owners. The new API consumes a prepared head and borrows whole 64-byte
descriptors with a word-sized native owner. Name and native fields follow
the sibling RE-009-node115-open-family-cleanup observations. Their types
are inferred. The collector reads only the leading ownership fields.
The caller at 0x5828228 sets both tail pointers to 8, so its slice is
empty. Other inputs below are synthetic tests of the generic body.

At ELF VA 0x5b9ae60 the first size computation distinguishes fused
head 3, empty 2 and live 0/1. The optional tail contributes the pointer
difference divided by 64. The allocation uses 32 bytes per output.
The copy at 0x5b9af02 precedes a second size computation. For unchanged
valid slices the estimates agree, excluding the unsigned above edge to
0x5b9b06a. That fallback passes length zero, alignment 8 and size 32
to 0x5963a10. The output increments once for tag <=1, then once per
descriptor in ascending order. The sibling open-retention replay covers
the field clone branches. This replay folds size operands, with branch
meaning and ordering inferred from the logged control flow.

LSDA at 0x3fa374 distinguishes failure at 0x5b9aebe (original live
head only) from reserve unwind (copied live head followed by vector).
The latter vector still has zero initialized elements. Its drop at
0x5b26910 calls the same 0x5b21a70 as the standalone head on both
ordinary and exceptional element paths, then frees by capacity.
The earlier generic vector match can thus be associated with retained
options here. The record, vector and reserve already have registrations.
No new window or gate requested.

Test results: 1,904/1,904 front/back consumption cases per optimization
level, including repeated exhaustion. Both runs match on capacity, length
and ordered owner IDs. All six changed shifts or calls rejected. A weaker
reserve-only check missed a reduced second estimate during development.
Replay now requires equality. Locked Cargo tests passed 17/17 and the
owned budget Python suite passed 14/14. The optimized gather wrapper calls
a 726-byte SpecFromIter versus 643 target bytes. No normalization or
byte credit. No native calls, forced unwinds or captured execution.

Runtime logs: offline.log contains complete selected collector and callee
disassembly, FDE hashes, landing pads and probe output hashes. tests.log
records Cargo results. Reproduce from root with Capstone, GNU binutils,
rustc 1.95.0 and work/index. Replay loads the sibling retained-options
verifier first. Next resolve default-family insertion after retention.

```sh
q=research/work-items/RE-009-node115-owned-db-open-budget/descriptor-collector
python3 "$q/replay.py" | diff - "$q/offline.log"
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
```
