# RE-002 · JSON string adapters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Link five complete format_escaped_str functions from the
[Wave 4](../RE-002-node115-thinlto-wave4-census/) and
[Wave 5](../RE-002-node115-thinlto-wave5-census/) records.
The locked w3_alloy25, w3cs and w5_serde_http projects reproduce all
earlier compiler slices. Two symbols in the selected objects share
the 710-byte body and relocation roles. Keep both in the comparison.

## Independent placement

Exclude all five [measured intervals](windows.json) before resolving
the fields. Retain eight uncredited reference functions.

* Two callers write the comma and colon around a JSON string key.
  Decode those calls and the intervening key writer from each FDE start.
  In each case the same write_all function writes both separators.
  The eight bytes preceding that punctuation contain a single double
  quote. The second copy is also the sole byte between the closing
  brace and false literals in the Value serializer.
* For each of the two vector-backed writers the neighboring independent
  reserve calls on either side agree on a previously reconstructed
  [allocator helper](../RE-002-node115-sort-reverse-link/).
  Recover the two escape table slots from the unique 272-byte pair of
  compiler objects. GLOB_DAT supplies the memcpy destination.
* The external map entry and Value serializer at `0x25ad070` and
  `0x25bf910` both call the BytesMut writer. Reconstruct those
  complete external functions from the Wave 5 compiler objects and
  compare their put_slice, write error, overflow and Location references.
  The 24-byte write error descriptor agrees with its message.
  The compiler path names bytes 1.12.1 line 1268, column 9. The
  relocated node descriptor names vendored bytes line 1178, column 9.
  Keep this discrepancy separate from the exact instruction bytes.

## Results

The [comparison](linked-comparison.json) preserves the unlinked
2,519 matching bytes and the 2,539 matches after the
[earlier external slots](../RE-002-node115-thinlto-external-slots-link/).
Recompute all destinations independently before checking the previous
partial bodies. The two memcpy fields at offsets 154 and 520 in each
710-byte body and the panic slot at 732 in the 736-byte body agree.
All other bytes of those partial records equal their compiler inputs.

Full placement gives **2,746 of 2,746 bytes** with zero masks. Check
22 PLT32, 28 GOTPCREL and 10 PC32 operands. All five CIEs and unwind
instruction programs agree separately and none has an LSDA. Shifting
each start by one byte fails. A one-bit compiler corruption at every
offset fails or invalidates a relocation. Moving each destination by
eight bytes gives 62 differences in 60 tests. All 912 alternative
bindings fail with 3,215 differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0. Follow the
[external-slot recipe](../RE-002-node115-thinlto-external-slots-link/)
for the cached crates, compatible OpenSSL headers and locked ThinLTO
objects. Pass the existing object directory or build in a fresh root.

```sh
set -e
p=research/work-items/RE-002-node115-json-string-adapters-link
python3 -B "$p/rebuild.py" --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$(mktemp -d)"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the retained surge objects and
the separate clean build. Neither probe nor node was run. Other methods,
data identity, dynamic libraries and whole-ELF identity remain open.
