# RE-002 · clap usage builders and the vendor source path

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct the [registered](windows.json) create_help_usage,
create_usage_no_title and get_required_usage_from sections of clap
2.34.0. The original [source bytes](source-code.bin) from
[Wave 5](../RE-002-node115-rust-vendor-wave5-census/README.md)
have 18,629 equal bytes. The [linked sections](linked-code.bin)
agree on 19,644 of 19,644 bytes without a mask.

## Source path evidence

The source Location records for usage.rs in the captured image
contain the path
`/home/ubuntu/hl/code_Mainnet/z_vendor/clap/src/app/usage.rs`.
The original local crates.io source path was 92 bytes. The target
path is 59 bytes. The local data block failed to match. Keep
the [same lockfile and harness](../RE-002-node115-clap-alloc-roles-link/README.md)
and pass the clap root to rustc through `--remap-path-prefix`.
The resulting 200-byte data block has a single placement after
clearing only dynamic RELATIVE pointers. Check all five Location
payloads including path and terminator. Replaying with the
unremapped object set still fails the source data check.
This path identifies the embedded build prefix. It does not
establish the entire build environment or vendor tree.

## Direct checks

* Exclude the three measured FDEs from the witness reader. Derive
  172 fields from 1,464 independent reference sites in 166 other
  FDEs. Check 64 fields against uniquely placed compiler sections.
  The first attempt to select all GOT aliases from their referent
  hit two slots. Use disjoint compiler references where available.
  The remaining six GOT fields each have a single possible slot
  for the uniquely placed compiler symbol.
* The local 21-, 124- and 289-byte helpers individually have six,
  eight and three placements in the region when excluding compiler
  fields. Their 16-byte-aligned sequence occurs just once. Use
  this run to place six direct calls. Preserve all candidates in
  [the report](linked-comparison.json).
* The other 23 fields use the unique source data block, adjacent
  string sections or exact merged format strings. The two vtables
  in the data block are used for position only. Their function
  slots are recorded without coverage credit.
* [Replay](rebuild.py) constructs all three sections before raw
  comparison. Apply 166 GOTPCREL, 72 PLT32 and 33 PC32 fields.
  Perturbing each by eight fails in 282 bytes combined. All one-byte
  shifts fail. Verify unwind profiles including 704 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-clap-usage-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two independent offline builds reproduced all three hashes.
Separate checks verified IDs, historical source and target hashes,
each relocation, all reference groups and disjointness. The six
Wave 5 tests passed. No captured executable was run.
