# RE-002 · Value deserializers and Expected tables

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Link five existing [Wave 5](../RE-002-node115-thinlto-wave5-census/)
visitors and two previously unregistered invalid_type helpers from
the same w5_serde_http compiler object. Match the earlier raw slices
and relocation geometry. Preserve the original IDs and both prior
unplaced and partially placed evidence.

| Node starts | Compiler role | Expected text | Bytes each |
| --- | --- | --- | ---: |
| 0x14fefc0, 0x4d516e0 | invalid_type | | 57 |
| 0x14ff000, 0x4d51720 | deserialize_str | hex string or byte array | 189 |
| 0x14ff0c0, 0x4d517e0 | deserialize_u64 | u64 | 212 |
| 0x14ff1a0 | deserialize_u64 | usize | 212 |

The last row shares the u64 compiler code. Its three Expected vtables
format usize in this image. This evidence supports the shared code
and observed formatting. It does not establish the original type
parameter names or crate graph.

## Placement

Exclude all seven [measurements](windows.json) before reading
31 other FDEs. The [report](linked-comparison.json) retains direct
call sites, every chosen and competing Expected table, and each
formatter's string.

* Recover the GOT slots for [unexpected and invalid_type](../RE-002-node115-json-error-tables-link/)
  and [invalid_value](../RE-002-node115-json-numeric-link/) by unique
  full linked code. Confirm both type and value message prefixes.
* Decode two adjacent 245-byte Value methods. Each calls invalid_type
  once and a Value drop method twice. Two separate
  consumers call the string and unsigned methods, corroborate the
  drops and identify an additional unsigned specialization in the
  first group. Two 440-byte callers select 264-byte hex visitors.
  Confirm the visitors' parse, invalid length, cleanup, deallocation
  and unwind edges against the disjoint callers.
* For each group find all 32-byte tables referencing the same
  51-byte hex expectation formatter. Use the copy nearest the
  neighboring 245-byte method's own Expected reference. Within five
  slots, identify integer formatters by decoding their literal loads
  and lengths. Inspect every table copy of each selected formatter.
  Match the compiler's pre-relocation table bytes and the dynamic
  pointer at offset 24 for all 20 candidates.
* The image-specific placement hypothesis uses three distinct
  integer tables per visitor. Offset 69 uses the longest contiguous
  run of formatter tables. Offset 108 uses the table beside the hex
  cluster. Offset 165 uses the isolated adjacent u64 and usize pair.
  These are per-use placements. The public compiler uses one symbol
  for 108 and 165 while the node refers to different copies with
  identical formatter addresses. Coalescing either direction fails
  in all six tests, producing 16 differences. Exact code placement
  leaves this object graph discrepancy open.

## Checks

The raw compiler inputs match 938 bytes and the [previous external slots](../RE-002-node115-thinlto-external-slots-link/)
bring the count to 994. Reconstruct every operand before checking
that all 14 earlier placements agree and the rest of those partial
images are the raw compiler bytes.

Compare **1,128 of 1,128 bytes** with no masks. Check 22 PLT32,
19 GOTPCREL and 11 PC32 fields. Retain the different CIE and FDE
pointer bytes. Verify unwind programs, the personality reference
and all five 36-byte LSDAs separately. Neither 57-byte helper has
an LSDA. All one-byte start shifts fail. A one-bit mutation at
every compiler offset fails or invalidates a relocation. Moving
each destination by eight gives 55 differences across 52 trials.
All 417 alternate bindings fail with 1,208 differences, including
the equivalent table swaps.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0. Follow the
[external-slot recipe](../RE-002-node115-thinlto-external-slots-link/)
for the cached crates, compatible OpenSSL headers and locked ThinLTO
objects. Pass the existing object directory or build in a fresh root.

```sh
set -e
p=research/work-items/RE-002-node115-json-value-visitors-link
python3 -B "$p/rebuild.py" --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$(mktemp -d)"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the retained surge objects and
the separate clean build. Neither probe nor node was run. Other methods,
data identity, dynamic libraries and whole-ELF identity remain open.
