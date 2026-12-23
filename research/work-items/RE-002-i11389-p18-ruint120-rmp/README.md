# RE-002 #11389 p18: two ruint 1.20.0 MessagePack `Uint::serialize` bodies of node #115

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Attribution: dependency-tagged (component `foundation`, dependency `vendored-crates:ruint`), as the neighbouring ruint
  windows; unmodified crates.io ruint 1.20.0, no first-party credit.
- Result: two complete `.eh_frame` `.text` FDEs (1,039 bytes, 903 raw-equal) match compiled bodies of
  `<ruint::Uint<BITS, LIMBS> as serde::Serialize>::serialize` in every byte outside 4-byte relocation fields. The
  relocation fields stay masked; none were filled from the target. Shard `research/byte-windows/vendored-p18-ruint120-rmp.json`.

| FDE | bytes | raw-equal | body |
| --- | ---: | ---: | --- |
| `0x43c3c20..0x43c3e04` | 484 | 416 | 8-byte `to_be_bytes_vec` (a 64-bit Uint) |
| `0x43c44c0..0x43c46eb` | 555 | 487 | 16-byte `to_be_bytes_vec` (a 128-bit Uint) |

## Observations

- Both node bodies test the rmp-serde runtime `is_human_readable` flag (serializer +0xa). The human-readable path writes
  `{:#x}` into a `StackString` through `core::fmt::write` and calls rmp `write_str` (0x41c6610); the binary path
  allocates the big-endian bytes and writes the bin marker, length and bytes into the `Vec<u8>` writer inline
  (three calls to a `RawVecInner::reserve` helper at 0x43bd910). The compiled bodies have the same callees.
- Harness: the [RE-002-node115-deps-wave-alloy-serde](../RE-002-node115-deps-wave-alloy-serde/) probe (source, features,
  vendored crate trees unchanged) with two changes: ruint 1.20.0 from crates.io instead of the vendored ruint 1.21.1
  (`Cargo.lock` checksum `f5e99bff...`, the same archive as
  [RE-002-node115-ruint-div-link/ruint-1.20.0.crate](../RE-002-node115-ruint-div-link/)), and codegen-units = 4.
- Control 1 (`offline.log`): the unchanged probe (ruint 1.21.1) at codegen-units 4 gives bodies of both lengths that
  are not relocation-qualified (388 and 460 raw-equal bytes). ruint 1.20.0 and 1.21.1 have the same
  `support/serde.rs` apart from a test comment, so the difference comes from other ruint code (the LowerHex /
  `to_be_bytes_vec` side), as RE-002-node115-ruint-msgpack-link also found for neighbouring bodies.
- Control 2: ruint 1.20.0 at codegen-units 1, 2, 3, 5, 6, 8 and 16 gives no qualified body for either FDE.

## Inferences

- Node #115 links ruint 1.20.0 for these serializers, in agreement with the z_vendor/ruint panic-location fit
  (RE-002-i11389-revm-ruint120). Codegen-units = 4 is a build device that reproduces the node's inlining here; it is
  not a claim about the node's own build settings.

## Unknowns

- The other two members of this family on the p18 list, 0x43c4270 (298 B, 64-bit) and 0x43c3e10 (379 B, 128-bit),
  call an out-of-line `<&mut rmp_serde::Serializer<W, C> as Serializer>::serialize_bytes` (0x4199e30, 332 B, 13
  callers in node #115). In this probe serialize_bytes is inlined into them at every codegen-unit count tried. The
  wave-3 `w3cs` harness keeps a qualified 332-byte serialize_bytes out of line but has no 64/128-bit Uint
  serializer for that writer; adding one changes the inlining (not committed; notes of worker p18).
- Which alloy types own the two Uints (the 64-bit one is a quantity-style field; the callers were not traced).

## Reproduce

```sh
sh build.sh pk1; sh build.sh pk2
python3 -B census.py --generate pk1/release/deps pk2/release/deps
python3 -B census.py --rebuild pk2/release/deps
python3 -B census.py
python3 tools/run_tests.py --only tests/test_i11389_ruint120_rmp_115.py
```

`offline.log` holds the raw output of these commands and of the controls.
