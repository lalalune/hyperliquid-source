# RE-009 storage #3910 · Default descriptor after the ownership snapshot

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 36b44e4e4200f7c618f644cd992b022bcc207aa6. Independent MIT Rust
in src/node115-owned-db-open/family.rs with the existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: PreparedFamilies now connects the descriptor collector
to the pre-conversion state of open_cf. Previously the Rust path stopped
at retained handles. This follows the successful directory route through
the FDE 0x3d5ed10..0x3d6032d. See RE-009-node115-open-family-cleanup
for the earlier dependency comparison and open-retention for transfer
of the saved owner vector from stack +0xe8 into the result.

At ELF VA 0x3d5ee28 RBP receives the descriptor count. The owner
collection at 0x3d5ee82 precedes 0x3d5f0af, where zero selects plain
open via 0x64e6f90. The nonempty arm reads length and pointer at +56
and +48. It tests seven bytes as two overlapping little-endian words
and short-circuits on the first match. Exhaustion constructs the same
bytes at 0x3d5f144 and 0x3d5f14b. The independent comparison and store
operands agree through the overlapping byte. Duplicate names stay in
order, including repeated defaults. Embedded NULs in these inputs only
exercise the scan before C string construction.

0x64e6c58 resolves to the registered rocksdb_options_create at
0x5d35660. A null return branches to 0x3d5fe7e. Its diagnostic is
32 bytes at 0x4578e0 and its relocated location at 0x64c0f00 gives
db_options.rs line 3065 column 13. The Rust callback models failure
with None. On success, zero stores at stack +0x68 and +0x78 make the
environment and both caches absent. The unused block payload is ignored.
The owner vector remains unchanged. Descriptor growth calls 0x43bbb80
only on capacity equality, doubles with a minimum of four and passes
alignment 8 and size 64. The four stores at 0x3d5f1f3..0x3d5f205
append the new slot before name conversion at 0x3d5f21d.

Test results: 7,374/7,374 cases at each of two optimization levels.
All name lists through length four over six values, every ASCII
replacement at each of seven positions and seven longer lists run at
three spare capacities. Some cases repeat. The target-derived oracle
checks insertion, length, capacity, appended bytes and owner count.
Rust checks original identities and ordering, exclusive ownership after
drop and base retention inside the creation callback. Five immediate
mutations failed. Locked tests passed 18/18 including null creation.

Runtime logs: offline.log retains selected instructions and bytes,
complete FDE hashes, relocation targets and input/output digests.
tests.log records Cargo results. Run from root with rustc 1.95.0,
GNU binutils, Capstone and work/index. The sibling retained-options
verifier provides digest and unwind checks.

```sh
d=research/work-items/RE-009-node115-owned-db-open-budget
python3 "$d/default-insertion/replay.py" | diff - "$d/default-insertion/offline.log"
python3 "$d/descriptor-collector/replay.py" | diff - "$d/descriptor-collector/offline.log"
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
```

Static analysis plus synthetic Rust probes only. No native handles or
captured processes ran. No new compiled comparison, masks, registration
or progress gate. Native constructor reachability on failure, directory
errors and the exact panic machinery remain outside this model. Next
trace name conversion at 0x3dd6870 and its partial-vector cleanup.
