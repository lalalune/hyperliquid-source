# RE-002 vendored-crates p16 · serde_bytes `ByteBufVisitor` string and byte readers for rmp_serde

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the captured
program was never run.

## Claim

Two complete `.eh_frame` FDEs of #115 compare relocation-qualified with `serde_bytes` 0.11.19,
the unmodified copy vendored by [RE-008-alt-state-type-decoders](../RE-008-alt-state-type-decoders/README.md),
built with Rust 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units, `-C llvm-args=-import-instr-limit=70`
and tikv-jemallocator as the global allocator, with the decoder in a library crate that a binary crate links:

| FDE | Bytes | Function | Raw equal | Equal outside relocation fields |
| --- | ---: | --- | ---: | ---: |
| `0x3f47580..0x3f475eb` | 107 | `<ByteBufVisitor as Visitor>::visit_bytes::<rmp_serde::decode::Error>` | 95 | 95/95 |
| `0x3f47980..0x3f479f0` | 112 | `<ByteBufVisitor as Visitor>::visit_str::<rmp_serde::decode::Error>` | 100 | 100/100 |
| `0x3f475f0..0x3f4776b` | 379 | `<ByteBufVisitor as Visitor>::visit_seq::<SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>>` | 351 | 351/351 |
| `0x3f47770..0x3f47980` | 528 | `<ByteBufVisitor as Visitor>::visit_seq::<&mut rmp_serde::decode::SeqAccess<ReadRefReader<[u8]>, DefaultConfig>>` | 496 | 496/496 |

Four windows, 1,126 bytes: the first two (219 B) were registered first; the two `visit_seq` windows (907 B) were added
later, after the build change described under "Build layout". They are upstream crate code: component `action-wire`, because the only user found is
the MultiSigVecData bytes field, and dependency `vendored-crates`. They are not first-party credit.

## Observations

- Both bodies copy a slice into a new `Vec<u8>` and write tag 9, the `Ok` niche of
  `Result<ByteBuf, rmp_serde::decode::Error>`, the same niche as in
  [RE-010-i3912-multisig-bytes-field](../RE-010-i3912-multisig-bytes-field/README.md).
- Their only direct caller is FDE `0x333c8c0..0x333d08d`, which RE-010-i3912-multisig-bytes-field identifies as
  `any_inner::<serde_bytes::ByteBufVisitor>` of `rmp_serde::Deserializer<ReadRefReader<[u8]>>`. It calls
  `0x3f47580` twice, for binary data and for a string that is not UTF-8, and `0x3f47980` once, for a UTF-8
  string, as `rmp_serde` 1.3.0 `any_inner` calls `visit_bytes` and `visit_str`.
- The first two bodies have three GOT-relative fields each (object relocation type 9): `_rjem_malloc`, `memcpy`,
  `alloc::raw_vec::handle_error`. The two `visit_seq` bodies also have GOT fields for `RawVec<u8>::grow_one`,
  `_rjem_sdallocx`, `panic_const_add_overflow` and (rmp only) `rmp_serde::decode::any_num::<ReadRefReader<[u8]>,
  u8 PrimitiveVisitor>`, plus one PC32 field for a panic location and one PLT32 field for `_Unwind_Resume`.
  `verify.py` reads the GOT slot of each GOT field in #115, decodes the destination of each PC32 and PLT32 field
  from #115, and requires that one source symbol maps to one destination across all four functions:
  `_rjem_malloc` to `0x6355830`, `handle_error` to `0x141e264`, `grow_one` to `0x141e080`, `any_num` to
  `0x14bae70` (the rmp `any_num` instance registered as `node115-rmp-json-w13-14bae70`), `_Unwind_Resume` to
  `0x63f0a50`, `memcpy` to the dynamic import. The relocation values in `records.json` therefore come from
  #115, not from a link of ours.

## Build layout

- The first version of this packet built one binary crate and matched only `visit_bytes` and `visit_str`. There the
  rmp `visit_seq` called `any_num` with a direct 5-byte call (527 B against 528 B) and the `SeqDeserializer`
  `visit_seq` kept the capacity in another register. `-Zshare-generics=yes` did not help, and adding
  `-C llvm-args=-import-instr-limit=70` alone to the single-crate build changed neither body.
- Moving the decoder into a library crate `l` that a binary crate `b` links, and building with
  `-C llvm-args=-import-instr-limit=70` (the setting found by vendored-crates-p14 for rmp `any_inner`), gives both
  `visit_seq` bodies at the #115 length with every byte outside relocation fields equal, and leaves the first two
  bodies unchanged. This is a build device that reproduces the GOT call; it is not a claim about which crate of the
  node holds the decoder.

## Limits and near misses

- The caller `any_inner` at `0x333c8c0` is already registered by another packet (`alt-state-extra-333c8c0`) and is
  not claimed here; this build gives an instance of equal length (1,997 B), not checked byte for byte.
- The bodies depend only on `serde_bytes`, the `rmp_serde` error type and the allocator. The MultiSigVecData
  stand-in fields in `l/lib.rs`, taken from RE-010-i3912-multisig-bytes-field, only make the instances exist.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

```sh
python3 research/work-items/RE-002-node115-vendored-p16-bytebuf-visitor/verify.py
python3 tests/test_vendored_p16_bytebuf_visitor_115.py
cd research/work-items/RE-002-node115-vendored-p16-bytebuf-visitor && sha256sum -c MANIFEST.sha256
```

`verify.py` builds the workspace twice in fresh target directories under `work/`, with all crates from
in-repository path patches and `--offline --locked`. It requires identical results, compares, and rejects seven
corruptions: flipped opcode, flipped target bytes, short body, swapped bodies, missing relocations and wrong
relocation kind. `--write` refreshes `bodies.bin` and `records.json`. [offline.log](offline.log) is the raw output.
