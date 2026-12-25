# RE-002 (11389): rmp-serde field writers of Alloy Header values, with const-hex 1.14.1

Target: Linux x86-64 node 115 (artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301). Static analysis only; no captured binary ran.

## Result

Four new windows, 1,419 B, each one complete .text FDE. Each rebuilt symbol has the same length as the node
function and equal bytes outside its RELA fields (1,335 B raw-equal in all). Every number is in offline.log.

| Window | Bytes | Raw-equal | Function |
|---|---:|---:|---|
| 0x43cc5d0 | 498 | 459 | Compound<Vec<u8>,C>::serialize_field for key extraData and an alloy_primitives::Bytes value |
| 0x43cbed0 | 307 | 292 | Compound<W,C>::serialize_field of an Option<FixedBytes<N>> (key in registers) |
| 0x233b3d0 | 307 | 293 | the same generic in another crate copy |
| 0x5b6c640 | 307 | 291 | the same generic in another crate copy |

All four are registered as dependency vendored-crates (vendored-crates:rmp-serde) under component foundation,
like the neighbouring field writers of RE-002-node115-deps-wave-alloy-serde. Not first-party credit.

## Observations

- versions.tsv (RE-002-node115-data-objects) fits const-hex 1.14.0 or 1.14.1 to node 115, not 1.20.0.
  const-hex 1.14.1 serializes bytes as serialize_str(&encode_prefixed(..)), a heap String.
- 0x43cc5d0 checks the named-struct flag, writes the msgpack fixstr 0xa9 and the nine bytes extraData inline, then
  for a human-readable serializer calls const_hex::encode_inner at 0x4592490 and rmp write_str at 0x41c6610 and
  frees the String; otherwise it writes a bin length (0x41c5b90) and copies the bytes.
  Its only direct caller is 0x432b5b2 in the FDE at 0x432b250.
- Each 307 B copy has four direct call sites in one FDE (0x432adb0, 0x22daf00, 0x5ae0e20). 0x432adb0 writes the
  Alloy Header field names (parentHash ... blockAccessListHash) through rmp-serde.
- harness/ is the RE-002-node115-deps-wave-alloy-serde probe (Alloy 2.1.1, alloy-primitives 1.7.3, rmp-serde 1.3.0,
  serde_json; ThinLTO; overflow checks) with all seven of its features as defaults, codegen-units 64 and
  const-hex 1.14.1 from crates.io instead of the vendored 1.20.0. Package renamed hl_i11389_alloy_hex14.
- census.json lists each direct callee: 12 rows equal outside relocations, 4 of different length
  (two rmp write_str copies, rmp write_bin_len, one FixedBytes::serialize), 1 not compared (_Unwind_Resume).

## Inferences and unknowns

- Negative control (offline.log): the committed probe (const-hex 1.20.0, its own crate name, same features and
  codegen-units 64) produces no body equal to 0x43cc5d0 or 0x43cbed0. The control changes both const-hex and the
  crate name, so it does not by itself isolate const-hex as the only cause for the 307 B bodies.
- N of FixedBytes<N> and which Header fields use the 307 B writer are not established here.
- No gate change.

## Reproduction

    d=research/work-items/RE-002-i11389-p18-alloy-hex14
    (cd $d && sha256sum -c MANIFEST.sha256)
    CARGO_TARGET_DIR=<new dir> python3 -B $d/census.py --verify --rebuild
    python3 tools/run_tests.py --only tests/test_i11389_alloy_hex14_115.py
