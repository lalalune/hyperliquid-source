# RE-009 #3910 storage · Close after the last database owner

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c7fb41b49945bc198ec63f9b3272360250bb9acc. Independent MIT Rust
in src/node115-owned-db-open/{lib,lifecycle}.rs. Unchanged Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: Before this change the open projection had no database
close effect. Automatic field destruction released retained records before
family values. OpenedDatabase::into_shared now consumes the successful
result, pairs it with an optional directory reference and provides an
Arc owner. Its destructor clears family owners, calls the supplied DB
close once and allows field drops to release the path, retained records
and directory. Handle owners come from open_with_families. The raw-word
convenience API does not itself supply handle destruction.

The native-hub-fold packet identifies two temporary and one final
release. This replay checks the following ELF VAs against actual FDEs.

- 0x1697b60 dereferences the incoming word. 0x38fbf60 and 0x563bed0
  take the inner pointer directly. Each passes +72 to 0x5c40c00, then
  loads +64 for the call via 0x64e20f8 → 0x5d35a10. These are the
  open-result fields +56 and +48 after two counter words.
- Clear zeros root and length, advances via 0x5c40d00 and releases
  node+0x110+8*i through 0x64e20a0 → 0x5d343c0 after optional key
  release. The earlier wave5 alloc clear body agrees at 247/255 raw
  positions and 255/255 with all four observed placements. No masks.
- At 0x5d35a26 the non-null inner object's vtable+24 dispatch is
  compared to slot 0x64ed298. The vtable address point installed
  on the fast path is 0x64c82b0+16. Its slot 0x64c82d8 and the
  comparison slot both resolve to 0x5d35970. The fast path and this
  destructor share calls to 0x5d350c0 and 0x5d54ef0. Other dynamic
  types use the indirect call at 0x5d35ac3. This does not identify
  the incoming vtable for any actual database.
- After the empty tree drop each owner frees path storage if allocated,
  walks retained records in 32-byte steps, then checks directory +96.
  The locked decrement reaches 0x1697d00 through 0x64e2100 on last
  reference. The shared owner is a logical model. The temporary
  pre-publication landing pads are outside its scope.

Test results: 1,152 traces twice at rustc levels 0 and 3. Flat expected
events combine earlier open rules, final-key replacement, clear order,
close, retained stride and optional directory lifetime. Counts 0..8
selected extra references, a surviving weak pointer, independent
directory reference, missing handles, null DB, errors, duplicate and
multi-level trees through 145 descriptors. Five instruction and five
relocation mutations rejected. Twelve prior replays matched, Cargo 18
and Python 14 passed.

Runtime logs: offline.log and tests.log. Only synthetic Rust executed.
No native calls, allocator comparison, scheduling or unwind equivalence,
new byte registration or gate request. Next resolve actual native DB
construction against the conditional destructor dispatch.

## Reproduce

Repository root with work/index, Python 3.12, Capstone 5.0.7, binutils
2.42 and rustc 1.95.0. Compiler flags are in replay.py.

```sh
d=research/work-items/RE-009-node115-owned-db-open-budget
for i in shared-close bulk-ownership iterator-release descriptor-collector default-insertion family-names family-call family-map open-result open-retention cache-control evm-unwind; do
  python3 "$d/$i/replay.py" | diff - "$d/$i/offline.log"
done
python3 "$d/retained-options/replay.py" | diff - "$d/retained-options/comparison.log"
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
```
