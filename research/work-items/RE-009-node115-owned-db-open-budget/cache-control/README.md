# RE-009 storage #3910 · Last native cache owner

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 711c6fc37b77dabbcd5fa4e73cdc2c156ca27880. Independent MIT Rust
in src/node115-owned-db-open/cache_control.rs. No captured code runs.

## Evidence

Change types: non-ui

Proof of change: The retained options packet ended at the Rust Arc.
The existing registered Arc and native wrapper bodies need no duplicate
credit. Follow the +24 cache release in 0x4534ac0 via GOT 0x64e2120 to
0x5c414a0, then slot 0x64eab60 to 0x5d35150. For a non-null wrapper
with non-null control at +8, 0x5d35166 calls 0x5d350c0 before sized
wrapper deletion. These are ELF VAs. offline.log records raw FDE-bounded
bodies, relocations, decoded branches and counts after each operation.

The pair at control +8 equal to 0x100000001 takes the clear-both path,
dispatching +16 then +24 without reading the libc flag. Otherwise the
low word decrements, using lock xadd when the flag is zero. Only old
count one reaches 0x5d35070. That helper calls +16 **before** rereading
the flag and decrementing the high word at +12. Only old weak count one
dispatches +24. Strong, weak, dispose and destroy are inferred roles.
The hook models an additional weak release during disposal.

Test results: 40/40 static branch traces matched at rustc opt levels 0
and 3. The bounded evaluator tracks count arithmetic, equality, dispatch
offsets and flag reads over both complete release FDEs. Every non-padding
instruction was visited. Five mutations of the packed load, branches,
virtual slot and locked counter offset were rejected. The high-bit cases
test word arithmetic only. 14 Cargo and 14 Python tests passed.
Initial make doctor and make verify passed. On the base revision
catalogue-check reported stale README.md, outside this assignment.

Runtime logs: offline.log and tests.log. From repository root with the
existing FDE index, Capstone, GNU readelf and Rust 1.95.0 run

```sh
q=research/work-items/RE-009-node115-owned-db-open-budget/cache-control
python3 "$q/replay.py" | diff - "$q/offline.log"
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
```

Both builds use the same checked-in library and probe, without linking
RocksDB. The sequential model assumes valid owners and normal callbacks.
It does not prove concurrent interleavings, concrete vtables, allocator
behavior, compiler byte identity or a component gate. Next connect
the native cache installation to the Rust retained record at open.
