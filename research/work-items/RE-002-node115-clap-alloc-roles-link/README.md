# RE-002 · Rust alloc in the clap compilation units

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The 28 [existing windows](windows.json) retained compiler relocations.
Place 27 distinct [unlinked sections](source-code.bin) from the Rust
1.95.0 clap compilation units. Equality rises from 23,952 to 25,896 of
25,896 [linked bytes](linked-code.bin). There is no comparison mask.

## Source

[Rebuild](rebuild.py) takes the clap exercise and release profile
from [Wave 5](../RE-002-node115-rust-vendor-wave5-census/README.md).
Retain only clap 2.34.0 with default features disabled and
tikv-jemallocator 0.6.0 as direct dependencies. Use the reduced
[lockfile](clap.lock), ThinLTO and saved compiler objects. The
original licensing and checksums remain in the earlier evidence.
This reproducer is a layout probe. It does not establish the node's
original Cargo graph.

## Placements

* Check each historical unlinked source and FDE extent. Match the 16
  clap compilation units to local FDEs in `[0x162c800, 0x1676000)`.
  Exclude compiler fields only for screening disjoint helper and caller
  bodies. For the measured functions substitute the original unlinked
  sections in the placement index. The witness reader rejects all 28
  measured FDEs.
* For 410 fields require one destination per compiler reference kind
  and symbol across eligible callers. Each witness has an unambiguous
  compiler definition, a unique placement in the region and at least
  16 nonrelocation bytes. The [report](linked-comparison.json) records
  35 groups with 1,294 sites in 141 disjoint FDEs. Another 83 fields
  refer to uniquely placed compiler sections including self calls.
* Derive 13 fields from three neighboring Location records. Validate
  each path and payload. An initial check used the whole merged string
  section and failed. The replay uses the actual path symbol extent
  including the terminator. Two or_insert sections at `0x166daf0` and
  `0x166dc60` have identical compiler bytes. Their separate callers
  also invoke a 206-byte cleanup. Match the element drop from that
  cleanup to the corresponding source specialization. Two drop_slow
  symbols at `0x1660100` share one body and identical compiler fields.
  Distinct slots from disjoint users resolve to that same start.

## Checks

Build all predictions before comparing measured bytes. Verify 290
GOTPCREL, 141 PLT32 and 75 PC32 fields. Every one-byte shift fails.
The 506 individual field perturbations by eight fail in 522 bytes
combined. Check unwind profiles including 1,400 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-alloc-roles-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-roles
python3 -B "$p/rebuild.py" --objects work/clap-roles/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Three independent object directories reproduced all hashes. An
earlier concurrent replay retained the previous JSON layout while
the reference lists were being grouped. The final script and both
saved object sets agree. The separate ID, historical hash, field and
witness audit and all six Wave 5 tests passed. Fourteen other
Rust alloc windows in the interval remain outside this result,
including a source miss at `0x165b410` and unplaced aliases.
No captured or rebuilt executable was run.
