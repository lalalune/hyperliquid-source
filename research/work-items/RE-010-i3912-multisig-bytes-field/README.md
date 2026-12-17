# RE-010 #3912 · serde_bytes field helper of MultiSigVecData (0x3be0d40)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. The captured program was never run.

- Component: `action-wire` (#3912). The function was on the risk-p02 part list (#3916) only because of
  where it sits in the address space. [RE-007-i3916-risk-bracket-3be0d40](../RE-007-i3916-risk-bracket-3be0d40/README.md)
  already excluded it from risk: its only caller is the MultiSigVecData decoder.
- Claim: the complete .eh_frame FDE `0x3be0d40..0x3be0dbe` (126 B) compares relocation-qualified with the
  serde-derive helper `__DeserializeWith::deserialize` that `#[serde(with = "serde_bytes")]` generates for a
  `Vec<u8>` field. It is built for `&mut rmp_serde::Deserializer<ReadRefReader<[u8]>>` with Rust 1.95.0.
  122/126 bytes are raw equal, and 122/122 are equal outside the one relocation field.
  The destination of that field is checked in the target. One new window, no raw-equal window, no mismatch.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

```sh
d=research/work-items/RE-010-i3912-multisig-bytes-field
python3 "$d/verify.py"
CARGO_TARGET_DIR=work/msb cargo +1.95.0 test --release --offline --locked --manifest-path "$d/Cargo.toml"
python3 tests/test_multisig_bytes_field_115.py
sha256sum -c "$d/MANIFEST.sha256"
```

`verify.py` builds the packet crate twice from empty Cargo homes. The build uses opt-level 3, overflow checks,
ThinLTO, the default 16 codegen units, v0 symbols and saved objects. It extracts both helper instances
(from `visit_map` and from `visit_seq`) and requires them to be byte-identical with identical relocations.
It also requires the two builds to be identical, compares the result with the target and rejects seven
corruptions. `--write` refreshes `body.bin` and `records.json`. [offline.log](offline.log) is the raw output,
with the workspace prefix removed.

## Observations

- The body calls its callee with `edx = 1`, compares the returned tag with 9 (the `Ok` niche of
  `Result<_, rmp_serde::decode::Error>`), and copies either the 24-byte `Vec<u8>` or the error.
  This matches the `?` in the generated `__DeserializeWith { value: serde_bytes::deserialize(d)?, .. }`.
  The deserialize call is inlined down to `any_inner(visitor, true)`.
- Relocation field: object offset 17, `R_X86_64_PLT32` to
  `<rmp_serde::decode::Deserializer<ReadRefReader<[u8]>>>::any_inner::<serde_bytes::ByteBufVisitor>`.
  In node #115 the call goes directly to FDE `0x333c8c0..0x333d08d` (1997 B). That body reaches the vtable whose
  `expecting` text is `byte array` (bracket packet above), which is what `ByteBufVisitor` prints.
- The only caller is the `E8` call at `0x320065b`, inside FDE `0x31fe860..0x32010cd`. That function names
  `struct MultiSigVecData with 5 elements`, and
  [RE-008-alt-state-type-decoders](../RE-008-alt-state-type-decoders/README.md) assigns it to `action-wire`.

## Inferences and limits

- The helper depends only on the field type (`Vec<u8>` through `serde_bytes`) and on the deserializer.
  The other MultiSigVecData field types in `main.rs` are stand-ins. The field names come from the RE-008 harness.
- The source has two identical instances, one from `visit_map` and one from `visit_seq`. Node #115 has this one copy.
  These bytes cannot show which instance it is, or whether the other instance was inlined or merged.
- The callee `0x333c8c0` is left to the vendored-crates lane and is not registered here.
- `serde_bytes` 0.11.19 is the unmodified copy that the RE-008 harness already vendors.
