# RE-002 · JSON raw value visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Resolve four [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/)
352-byte deserialize_str bodies at 0x1596470, 0x17077c0, 0x1e3dee0
and 0x525f530. Keep their IDs, compiler inputs and relocation geometry.
The probe's SliceRead and StrRead symbols have identical raw bytes.
The earlier census used SliceRead. The external string parser and
lookahead methods select StrRead. Preserve both symbols and their
relocation names in the [report](linked-comparison.json).

## Evidence

All four measured ranges are excluded from placement. The 21 external
witnesses receive no credit.

* The independently placed [map reader](../RE-002-node115-json-map-reader-link/)
  identifies the allocation, allocation error, copy, overflow panic and
  parse_str slots. Confirm the parser with its [linked code](../RE-002-node115-serde-json-reserve-link/).
* Match the nearest 775-byte lookahead in the preceding 0x110000 bytes
  against its complete compiler form. Check the string parser,
  invalid_type, repeated integer calls and error helpers. Between that
  lookahead and the measured function there is a single 355-byte map
  lookahead calling the same peek_error. Verify the entire compiler
  body and shared overflow slot. It references read.rs at line 570
  column 9. The published compiler object names line 597 column 9.
* Verify the Expected vtable, 25-byte formatter and `raw value` literal
  with three compiler units. Within 8 KiB of the read.rs location,
  select the only raw value table within three 32-byte entries of
  a formatter for `a string`. Check its immediate length of eight
  bytes to exclude longer literals with the same prefix.
* Fix all destinations before recreating the three older
  [rejected peer trials and partial placements](../RE-002-i3929-vendor-peer-relocations/).
  Check the original bytes, hashes and difference offsets, including
  all eighteen accepted GOT placements.

## Results

The compiler inputs match 1,236 bytes. Peer placements increase the
count to 1,308. After resolving 12 PLT32, 8 PC32 and 24 GOTPCREL
fields all **1,408 bytes** agree without masks. All CIE and FDE checks
pass. None has an LSDA. All one-byte start shifts fail. Flipping one bit
per input byte fails comparison or invalidates an operand. Moving each
reference by eight gives 44 differences in 44 tests. All 316 alternate
bindings fail with 890 byte differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached Wave 13 crates.

```sh
set -e
p=research/work-items/RE-002-node115-json-raw-visitors-link
export CARGO_BUILD_JOBS=2
d=$(mktemp -d)
python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares two retained compiler roots.
Neither probe nor node was executed. Exact original crate revision,
type and symbol identity beyond the observed references, remaining
code, linked data and whole-ELF equivalence stay open.
