# RE-002 · Rust support functions in clap

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct [37 previously unregistered FDEs](windows.json).
The two rust-alloc bodies include B-tree bulk_push and Vec::drop.
The 35 rust-core bodies include CharSearcher::next_match, formatting
adapters and drop glue for clap 2.34.0. The independent
[source sections](source-code.bin) have 5,840 equal bytes. The
[linked sections](linked-code.bin) agree on all 6,447 bytes
without a mask.

## Provenance and boundaries

Use the [locked offline build](../RE-002-node115-clap-alloc-roles-link/README.md),
[clap source prefix](../RE-002-node115-clap-usage-link/README.md)
and Rust 1.95.0. Upstream crates and Rust retain their licenses.
The [replay](rebuild.py) retrieves each section from the compiler
objects by symbol and index. Discovery used source signatures
outside compiler relocation fields. The subsequent placement
index uses fresh compiler bytes at all measured addresses.
No measured target field is used to predict a binding.

Each start has a complete .text FDE matching the compiler body
length and unwind profile including 452 LSDA bytes in aggregate.
Recompute [section runs](../RE-002-node115-clap-drop-runs-link/README.md)
to certify 31 placements. Three others have independent callers
and three formatting adapters have distinct aligned neighbors.
Identical source copies remain distinct FDEs and have 15 source
hashes in total. The [report](linked-comparison.json) records
the selected sections, candidates, starts and exclusive ends.

No overlaps were present among these ranges or with the 276
registry rows intersecting [0x162c800, 0x1678000) at a1b5a7fa6.
Replay checks the current registry, allowing only the same ID,
range and target hash for an integrated body. Separate mutation
checks rejected an alternate ID, shifted start and wrong digest.

## Independent references and controls

* Resolve 102 fields by 1,391 sites in 153 other FDEs, 29 by
  compiler section, 19 by local section order and seven by
  neighboring source data. Rebuild before raw comparison.
* The 205-byte assertion sequence occurs twice. Three distinct
  references place the middle strings. Nine references to
  consecutive Location records constrain two outer records.
  A separate 32-byte validator table bounds the pattern.rs
  Location. Check all twelve paths, lines and columns.
* Apply 83 GOTPCREL, 66 PLT32 and eight PC32 fields. Perturbing
  each by eight fails in 161 bytes combined. Ninety-eight
  alternate helper and 62 duplicate data substitutions all
  fail, differing in 533 bytes combined. All one-byte shifts
  fail. No data or alternative receives coverage credit.

```sh
p=research/work-items/RE-002-node115-clap-drop-and-btree-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the three hashes. Separate checks
verified each relocation, reference groups and disjointness.
The six Wave 5 tests passed. No captured executable was run.
