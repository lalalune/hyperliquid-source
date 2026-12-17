# RE-002 · Value serialization into BytesMut

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Resolve three complete [Wave 5](../RE-002-node115-thinlto-wave5-census/)
writers with the pinned w5_serde_http project. The original compiler
slices, symbols and all operand offsets are checked first.

| FDE start | Method | Raw | Prior slots | Linked |
| --- | --- | ---: | ---: | ---: |
| 0x2532490 | Serializer::collect_seq | 250 | 254 | 296 |
| 0x25ad070 | SerializeMap::serialize_entry | 208 | 216 | 262 |
| 0x25bf910 | Value::serialize | 1,015 | 1,019 | 1,147 |
| Total | | 1,473 | 1,489 | 1,705 |

## Independent placement

Exclude all three [measured intervals](windows.json) when reading
placement witnesses. Keep the six witnesses separate from the three
credited bodies. Derive recursion and collect_seq edges from the
existing FDE starts and the compiler's section references.

* Find the full [put_slice](../RE-002-node115-bytes-block-link/),
  [Error::io](../RE-002-node115-serde-json-helper-link/) and
  [zmij](../RE-002-node115-zmij-source-link/) bodies uniquely.
  Confirm the associated GOT entries.
* Rebuild the disjoint 736-byte escaped string writer directly
  from its Wave 5 object. It identifies the write error descriptor,
  BytesMut source Location and subtraction panic. Cross-check its
  two escape tables against the unique compiler data pair. Do not
  depend on earlier placements that used these measured functions
  as witnesses. The compiler bytes 1.12.1 source line 1268 differs
  from the vendored node line 1178. Both columns are 9.
* The numeric serializer role belongs to the only one of 50
  522-byte candidates making four put_slice calls. Check zmij, null,
  the two error sites and the overflow path. The Wave 5 numeric
  serializer has a 599-byte body with different integer calls.
  Its body receives no credit here.
* Decode the external bool entry writer at `0x25b8b70` to recover
  true, false, the punctuation run and the unreachable branch with
  its message, Location and panic slot. Verify all token bytes.
* Resolve the six Value dispatch entries from compiler PC32
  relocations. All destinations are inside the Value FDE.
  The only aligned match in .rodata is `0x5ef614`. Compare all
  24 bytes independently and test a one-bit mutation at each offset.
  Keep the table outside the code count.

## Checks

The [comparison](linked-comparison.json) matches **1,705 of 1,705
bytes** without masks. Preserve the [earlier partials](../RE-002-node115-thinlto-external-slots-link/)
and require agreement for all four previously placed panic operands,
including every earlier unplaced byte against the compiler input.
Verify 25 PC32, 22 GOTPCREL and 12 PLT32 fields. CIEs and unwind
programs agree separately. None has an LSDA. All one-byte shifts fail.
Corrupting one bit at every source offset fails or invalidates a
relocation. Shifting each destination by eight yields 59 mismatches
in 59 trials. All 505 alternative bindings fail with 1,385 differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0. Follow the
[external-slot recipe](../RE-002-node115-thinlto-external-slots-link/)
for the cached crates, compatible OpenSSL headers and locked ThinLTO
objects. Pass the existing object directory or build in a fresh root.

```sh
set -e
p=research/work-items/RE-002-node115-json-value-writers-link
python3 -B "$p/rebuild.py" --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$(mktemp -d)"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the retained surge objects and
the separate clean build. Neither probe nor node was run. Other methods,
data identity, dynamic libraries and whole-ELF identity remain open.
