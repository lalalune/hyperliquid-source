# RE-002 · clap formatting prefix

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct [three new FDEs](windows.json) preceding the Vec
writer group. The [locked clap build](../RE-002-node115-clap-usage-link/README.md)
yields 304 matching [compiler bytes](source-code.bin). All 315
[linked bytes](linked-code.bin) match without masking.

## Independent evidence

* Walk backward from the uniquely placed 1,606-byte parser method
  at 0x162c890. Require 11 adjacent compiler sections with complete
  FDE extents and 16-byte start alignment. Identify Debug for
  fmt Error, String write_char and String Display by positions
  in this run. Retain compatible source aliases.
* Verify the 32-byte Debug table and the 48-byte String table.
  They point to the first two measured addresses. All method
  slots resolve to the corresponding compiler bodies.
* An independent reference to the following Display message selects
  one of nine occurrences of the literal pair. Two other fields use
  62 disjoint compiler references in 33 FDEs.

## Verification

[Replay](rebuild.py) applies one PC32, one PLT32 and one GOTPCREL
field before reading any measured bytes. All three field perturbations
and one-byte shifts fail. The 12 alternatives fail in 31 bytes
combined. The [report](linked-comparison.json) preserves the
placements, controls, compatible symbols and unwind profiles.

```sh
p=research/work-items/RE-002-node115-clap-io-format-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Both offline builds reproduced the hashes. The collision check
allows identical reintegration. All three starts were absent in
f67be43f5. Shifted starts, conflicting IDs and changed hashes
failed. Separate checks verified the fields, hashes and disjointness.
All six Wave 5 tests passed. No captured executable was run.
