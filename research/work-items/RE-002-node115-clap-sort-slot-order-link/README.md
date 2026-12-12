# RE-002 · clap BTreeMap constructors and sort wrappers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct four [registered functions](windows.json) using the
[locked clap build](../RE-002-node115-clap-usage-link/README.md).
The [compiler sections](source-code.bin) match 1,245 bytes before
linking. All 1,373 [linked bytes](linked-code.bin) match without a mask.

## Placement hypothesis

Exclude all four target ranges from the witness reader. Also
exclude the adjacent 287-byte wrapper, all three drift helpers and
all three quicksort functions from the reference index. Check only
the nonrelocated spans of those seven functions. No call field from
the earlier drift or quicksort work supplies a prediction here.

* The stdout helpers at 0x166a980 and 0x166aa00 reference neighboring
  GOT slots 0x64e1e08 and 0x64e1e10. The caller at 0x16729c0 uses
  0x64e1e28, which points to the distinct 287-byte wrapper.
  Between these users are two adjacent dissimilar map constructors.
  Their compiler objects each call one of the 276-byte wrappers.
* Assign the two intervening GOT slots by encounter order in the
  constructors. The two pointers lead to adjacent 276-byte FDEs after
  the distinct wrapper. The next three GOT entries point to two
  2,720-byte quicksort functions and a distinct 2,965-byte function.
* Predict the aligned 1,681-byte drift pair in compiler section
  order immediately before the 1,937-byte third section and the
  quicksort group. The two same-size drift sections have identical
  source hashes. This local ordering predicts the wrapper calls.
  Raw equality tests the placements, with original hash-suffixed
  symbol identities still inferred.
* Six other bindings use compiler sections. Another 24 use 935
  disjoint sites in 141 FDEs. The [report](linked-comparison.json)
  retains the layout, excluded sites, alternative addresses and
  unwind profiles.

## Verification

[Replay](rebuild.py) applies 20 GOTPCREL and 14 PLT32 fields before
reading any measured bytes. Perturbing each by eight fails in
35 bytes combined. Swapping the wrapper slots costs two bytes.
Swapping the drift addresses costs four. All four shifts fail.
Check unwind profiles including 96 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-sort-slot-order-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Both offline builds reproduced the hashes. Separate checks verified
identities and hashes against a1b5a7fa6, all fields, reference groups
and disjointness. All six Wave 5 tests passed. No captured executable
was run.
