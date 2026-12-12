# RE-002 · Rust BTree VacantEntry insertion calls

The [independent comparison](linked-comparison.json) covers 75 complete
rust-alloc FDEs in Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [linked compiler output](linked-code.bin) matches 23,842 of 23,842
bytes, up from 21,871 equal positions. The 223 eligible caller IDs come
from `1be086991fa0c2cfed7c72961074473ba3140f56`.

## Cross-object evidence

The [replay](rebuild.py) uses the earlier
[ThinLTO](../RE-002-node115-thinlto-import-link/) and
[collections](../RE-002-node115-collections-monomorph-census/) harnesses
under rustc 1.95.0. The original compiler symbol, unlinked section bytes
and relocation tuple list must match. The caller's external references
are resolved by exact symbol name in other compilation units of the same
build. The replay recomputes the [BTree data witnesses](../RE-002-node115-btree-data-link/)
and requires both earlier artifacts to match their recorded contents.

The layout hypothesis is that insert_entry shares panic data with
the closest preceding insert_recursing group within 16 MiB. Two
separate endpoint witnesses establish that entry.rs line 416 column
46 and node.rs line 694 column 9 are 48 bytes apart. The intervening
24-byte record must match the entire compiler Location for node.rs
line 670 column 9, including the file payload and RELATIVE path
pointer. The other data field points to a 32-byte assertion with
one exact copy in .rodata.

The same group supplies the compiler data bindings for the external
insert_recursing helper. Each complete helper is placed at every
.text FDE of the right size. Only exact unmasked helper matches are
candidate destinations. All helper trials and caller predictions are
generated without inspecting a measured caller's displacements.
The independent set has one candidate per caller, with 247 GOTPCREL,
150 PC32 and 97 PLT32 operands. They are built from zeroed compiler
fields using the binding minus four minus the field VA. The replay
checks the full FDE extent, original target hash and every byte.

## Finite placements and retained failures

The [finite comparison](finite-comparison.json) covers 56 additional
callers. Each has 2–6 helper placements. One candidate per caller agrees
exactly across 166 trials. The [separate bytes](finite-code.bin)
match at all 16,747 positions, up from 15,377. Redirecting the helper
call to the unwind stub invalidates every comparison, changing 295
independent positions and 222 finite positions.

Six caller predictions fail. Five have only one helper placement
and one has three. All eight predicted digests and mismatch offsets
are retained. Restricting the search to the witness range and extending
it by 64 KiB gave the same failures as searching all matching-size FDEs.
Another 14 cases lack a complete helper binding, 71 have unavailable
call targets and one lacks a preceding group in range. All remain
uncredited. Helper identity beyond matched bytes, application types,
other dependencies and complete equivalence remain unresolved.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-btree-entry-link
python3 -B "$packet/rebuild.py" --objects work/target
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_collections_monomorph_census_115 -v
```

Two replays using separate locked collections builds with
`--collection-deps` agreed. The second used
`--overlay work/target/w20-unattributed-a` for available matching
compilation units. GCC 16.2.1 and 13.3.0 compiled the C wrapper.
No captured program ran. The Rust instructions retain the
[Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
