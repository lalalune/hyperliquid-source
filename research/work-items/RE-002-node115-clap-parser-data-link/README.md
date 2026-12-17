# RE-002 · clap parser, formatter and string joins

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct 22 [registered](windows.json) parser, formatting,
hashing and str::join_generic_copy sections in clap 2.34.0
and its Rust monomorphizations. The [source sections](source-code.bin)
from Waves 2, 4 and 5 have 16,411 equal bytes. The
[linked sections](linked-code.bin) agree on all 17,365 bytes
without a mask.

## Independent placements

* Reuse the [usage build](../RE-002-node115-clap-usage-link/README.md)
  with the embedded vendor path. Exclude the 22 measured FDEs
  from the witness reader. Resolve 146 fields using 1,548 other
  sites in 152 FDEs, 30 by compiler section and 13 by single
  GOT slot. The 29 constant pool fields use unique payloads or
  four other symbols agreeing on one merged format string.
* The remaining 31 fields use five literal runs, ordered data
  and two compiler jump tables. Check 1,504 bytes of structured
  data by independent references or source Location records.
  The first anchor lookup missed local symbols until it used
  the same .L prefix handling as the compiler reference index.
  Verify all nonpointer bytes, every RELATIVE pointer location
  and each path. These data placements receive no code credit.
* Seven Location records share the alloc/src/str.rs path,
  line and column. The adjacent Location and three preceding
  vtables of sizes 240, 432 and 488 isolate a single occurrence.
  Retain all seven alternatives in the [report](linked-comparison.json).
  A separate run of compiler strings identifies the end of the
  two adjacent join jump tables. Derive each 20-byte table from
  its source PC32 addends and code address. Check all ten entries
  before using the table starts to link the calling sections.

## Verification

[Replay](rebuild.py) constructs the 22 sections before comparison.
Apply 131 GOTPCREL, 40 PLT32 and 78 PC32 fields. Perturbing each
by eight fails in 259 bytes combined. All one-byte shifts fail.
Verify unwind profiles including 344 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-parser-data-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the three hashes. Separate checks
verified IDs, archived source and target hashes, each relocation,
reference groups and disjointness. The six Wave 5 tests passed.
No captured executable was run.
