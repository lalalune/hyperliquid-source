# RE-002 · clap helper references

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct the three [registered callers](windows.json) using
[compiler sections](source-code.bin) from the [locked clap build](../RE-002-node115-clap-usage-link/README.md).
Before linking 1,550 bytes match. All 1,638 [linked bytes](linked-code.bin)
match without a mask.

## Independent placements

Exclude all measured ranges from the witness reader. The four calls to
three unresolved bodies can be predicted from their surrounding code.
The [report](linked-comparison.json) preserves each difference and
excludes the three witness bodies from coverage.

* The fill method at 0x165bcd0 references all 20 textwrap source
  Locations of the compiler section. Remap the source path prefix for
  the Location search, retaining all line and column numbers. No other
  FDE surveyed references even one of these. Decode the LEAs and the
  shared reserve helper calls. The 4,302-byte compiler method still
  differs from the 4,057-byte target.
* The App clone at 0x165f470 has a unique 40-byte prefix, six
  independently identified callees and one GOT slot. Its compiler
  section is 2,962 bytes against 2,991 target bytes.
* The quicksort at 0x165ee70 has a unique 18-byte prefix, calls to the
  same small sort and pivot helpers at the same source offsets and a
  recursive edge. Its compiler section is 1,523 bytes against 1,528.
* Three other bindings use unique compiler sections. The remaining 17
  use nine groups of 1,200 disjoint sites in 154 FDEs.

## Verification

[Replay](rebuild.py) applies 13 GOTPCREL and 11 PLT32 fields before
reading the callers. Perturbing each by eight yields 24 differing
bytes combined. The eight cross-helper substitutions fail in 26
bytes combined. Each one-byte shift fails. Check unwind profiles
including 76 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-helper-references-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the hashes. Separate checks verified
identities and hashes against a1b5a7fa6, all fields, reference groups
and disjointness. All six Wave 5 tests passed. No captured executable
was run.
