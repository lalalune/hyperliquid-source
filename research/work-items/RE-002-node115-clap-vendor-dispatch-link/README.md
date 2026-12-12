# RE-002 · clap vendor and iterator methods

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct 37 [registered](windows.json) sections from the
vendor and ThinLTO censuses and Waves 2, 3, 5 and 20. These
include the clap 2.34.0 argument matcher, error constructors,
formatting and drop functions. The [source sections](source-code.bin)
have 14,518 equal bytes. The [linked sections](linked-code.bin)
agree on all 15,815 bytes without a mask.

## Independent placements

* Reuse the [usage build](../RE-002-node115-clap-usage-link/README.md)
  and rederive [compiler runs](../RE-002-node115-clap-drop-runs-link/README.md)
  with the 37 measured FDEs excluded from the witness reader.
  Resolve 272 fields using 1,409 other sites in 143 FDEs, 40 by
  compiler section, 12 by ordered local sections and one by GOT
  referent. Retain both names for the shared Map::fold compiler
  section at 0x1669660. This counts once.
* Eight fields reference unique source literals. One uses a
  unique source Location including the vendor prefix, line and
  column in arg_matcher.rs. The last references the 168-byte
  jump table of the section at 0x166abb0. Locate it by requiring
  the first aligned PC32 entry to resolve to the compiler branch
  destination. Reconstruct all 42 entries using their individual
  addends and compare the entire table before linking its user.
  Data receives no additional credit.

## Verification

[Replay](rebuild.py) constructs all sections before comparison.
Apply 198 GOTPCREL, 67 PLT32 and 70 PC32 fields. Perturbing each
by eight fails in 346 bytes combined. Forty-seven alternative
helper substitutions all fail, differing in 157 bytes combined.
All one-byte shifts fail. Verify unwind profiles including
704 LSDA bytes in the [report](linked-comparison.json).

```sh
p=research/work-items/RE-002-node115-clap-vendor-dispatch-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the three hashes. Separate checks
verified IDs, source and target hashes against a1b5a7fa6, each
relocation, reference groups and disjointness. The six Wave 5
tests passed. No captured executable was run.

## Wave 20 replay

The initial verification stopped at `registered Wave-20 windows
differ from the merge plan`. The explicit list lacked 0x1675240
(154 bytes) and both [reserve](../RE-002-node115-hashbrown-reserve-link/)
and [lookup](../RE-002-node115-hashbrown-raw-link/) comparisons
(47 complete hashbrown functions, 56,061 bytes). Replay now verifies
the three archive digests and these 48 additional placements,
preserving the original priorities, skips and source hashes.
