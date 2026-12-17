# RE-009 storage #3910 · Options carried into the opened database

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9d23c9dc1ff18689dd5c723bee84e062b32aaa2e. Independent MIT Rust
in src/node115-owned-db-open/retention.rs. Static offline analysis.

## Evidence

Change types: non-ui

Proof of change: RetainedOptions previously represented cleanup alone.
At ELF VA 0x452479c a new cache allocation starts at one strong owner.
The local at stack +16, block at +8 and options at +40 have distinct
lifetimes. After installing the native cache, 0x45247c1 increments
the Rust count. The replaced block cache is null from 0x4524729.
0x4524853 increments again and the options record starts with tag one
and the same cache. The 16-byte zero store at +56 excludes both
environment and primary cache. R8D is zero at the call to 0x3d5ed10,
as in RE-009-node115-owned-native-open's empty-family trace.

The base clone increments only the block owner here, reaching four.
The collector at 0x3dc2360 moves the head into record zero and clones
subsequent descriptors. Its output at stack +0xe8 transfers into result
+24 through +47 at 0x3d5fab2..0x3d5facf. The caller copies the result,
drops options via 0x4534ac0, then releases local and block. One retained
Rust owner remains. Native reference counts are separate. Field names
are inferred from the prior destructor bindings.

A second pair at 0x5828160 and 0x5b9ae60 uses the same projection.
Both descriptor loops read at stride 64 and emit at stride 32. In both
base and descriptor paths, +16 and +24 independently increment if
present, then tag +0 gates the nullable +8 owner. A missing block leaves
its payload unspecified. The probe compares only initialized values.
The public input slice contains just the ownership fields. It skips the
unread descriptor tail. The two base clones and both family loops are
checked against identical abstract owner IDs, including repeated IDs.

Test results: 601/601 cases at Rust 1.95.0 opt levels 0 and 3, covering
24 base inputs, all 576 ordered pairs and a 24-record batch. After
discarding inputs the probe checks order, identity and strong counts.
After vector release it checks every external owner has count one.
Four swapped source offsets failed and four signed overflow edges reached
UD2 in static analysis. No live Arc overflow was induced. 16 Cargo tests
passed. On the working base make verify stopped at a digest mismatch in
src/node115-risk-candidate-scan/lib.rs outside this component.

Runtime logs: offline.log retains bounded VA slices, bytes, complete
containing FDE hashes and target-derived expectations. tests.log records
the locked Cargo run. Reproduce from root with Capstone and work/index.
The sibling cache-control replay runs first to supply its verified reader.

```sh
q=research/work-items/RE-009-node115-owned-db-open-budget/open-retention
python3 "$q/replay.py" | diff - "$q/offline.log"
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
```

No captured code runs. Branch folding covers the four clone slices.
The vector traversal and success transfer are inferred from the logged
loads, stores and branches. This excludes arbitrary iterator states,
allocation failure, native open, and unwind during collection. An exploratory
standalone Rust iterator wrapper emitted 586 bytes versus 643 for
0x5b9ae60. It was a different probe, with no byte credit. No registration
or gate requested. Next resolve the reserve and cleanup callees for the
second collector and reproduce its complete compiler body.
