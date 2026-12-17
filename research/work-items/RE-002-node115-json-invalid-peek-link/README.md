# RE-002 · Lookahead on invalid JSON inputs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Link six 775-byte peek_invalid_type methods originally recorded by
[Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/).
The locked [Wave 5](../RE-002-node115-thinlto-wave5-census/)
w5_serde_http build reproduces all raw slices. Two compiler symbols
have the same bytes and field offsets. Preserve both symbol lists.
Use the StrRead method because the disjoint linked parse_str body
agrees with the named [StrRead implementation](../RE-002-node115-serde-json-reserve-link/).
The alternative compiler symbol refers to SliceRead.

## Placement

Exclude all six [measurements](windows.json) before collecting the
19 external FDEs in the [report](linked-comparison.json). No earlier
position-error placements are consumed.

* Five 298-byte unit visitors call peek_error, error, this method
  and fix_position. Two 389-byte number visitors call peek_error,
  parse_integer twice, this method and fix_position. Decode the direct
  calls from each external FDE start.
* Identify a unique 390- or 391-byte integer parser within 16 KiB of
  each reader. Require the matching peek_error and error calls.
  Confirm both direct integer edges in the two number visitors.
  In the group with two nearby 390-byte parsers, the shared error
  pair distinguishes the two.
* Use the full StrRead parser, [type error](../RE-002-node115-json-error-tables-link/)
  and [ParserNumber](../RE-002-node115-json-map-reader-link/) bodies
  to identify their GOT slots. Check the prior packet hashes.
* Rebuild each 33-entry case table from the compiler's PC32 addends
  and the external caller's reader address. Every destination is a
  compiler instruction boundary. Require one aligned match for each
  table in .rodata. The six tables account for 792 bytes of separate
  data evidence outside the code total.
* The [constants compilation unit](../RE-001-node115-first-party-wave4-consolidation/)
  also contains an identical unlinked body. Reproduce its 775 bytes
  at `0x1776910` and a seventh 132-byte table from the independent
  unit visitor. Keep this comparison uncredited and preserve its
  registry classification.

## Checks

The compiler inputs match 4,459 bytes. Applying 30 PLT32, 18 GOTPCREL
and six PC32 fields gives **4,650 of 4,650 bytes** with no masks.
All six CIEs and unwind programs agree separately. None has an LSDA.
All one-byte start shifts fail. Mutating one bit at each compiler
offset fails or invalidates a relocation. Each of the 924 single-bit
table mutations fails. Moving each destination by eight gives 55
differences in 54 trials. All 972 alternative bindings fail with
3,488 differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0. Follow the
[external-slot recipe](../RE-002-node115-thinlto-external-slots-link/)
for the cached crates, compatible OpenSSL headers and locked ThinLTO
objects. Pass the existing object directory or build in a fresh root.

```sh
set -e
p=research/work-items/RE-002-node115-json-invalid-peek-link
python3 -B "$p/rebuild.py" --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$(mktemp -d)"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the retained surge objects and
the separate clean build. Neither probe nor node was run. Other methods,
data identity, dynamic libraries and whole-ELF identity remain open.
