# RE-002 vendored-crates p16 · serde_bytes `ByteBufVisitor` string and byte readers for rmp_serde

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the captured
program was never run.

## Claim

Two complete `.eh_frame` FDEs of #115 compare relocation-qualified with `serde_bytes` 0.11.19,
the unmodified copy vendored by [RE-008-alt-state-type-decoders](../RE-008-alt-state-type-decoders/README.md),
built with Rust 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units and tikv-jemallocator as the
global allocator:

| FDE | Bytes | Function | Raw equal | Equal outside relocation fields |
| --- | ---: | --- | ---: | ---: |
| `0x3f47580..0x3f475eb` | 107 | `<ByteBufVisitor as Visitor>::visit_bytes::<rmp_serde::decode::Error>` | 95 | 95/95 |
| `0x3f47980..0x3f479f0` | 112 | `<ByteBufVisitor as Visitor>::visit_str::<rmp_serde::decode::Error>` | 100 | 100/100 |

Two new windows, 219 bytes. They are upstream crate code: component `action-wire`, because the only user found is
the MultiSigVecData bytes field, and dependency `vendored-crates`. They are not first-party credit.

## Observations

- Both bodies copy a slice into a new `Vec<u8>` and write tag 9, the `Ok` niche of
  `Result<ByteBuf, rmp_serde::decode::Error>`, the same niche as in
  [RE-010-i3912-multisig-bytes-field](../RE-010-i3912-multisig-bytes-field/README.md).
- Their only direct caller is FDE `0x333c8c0..0x333d08d`, which RE-010-i3912-multisig-bytes-field identifies as
  `any_inner::<serde_bytes::ByteBufVisitor>` of `rmp_serde::Deserializer<ReadRefReader<[u8]>>`. It calls
  `0x3f47580` twice, for binary data and for a string that is not UTF-8, and `0x3f47980` once, for a UTF-8
  string, as `rmp_serde` 1.3.0 `any_inner` calls `visit_bytes` and `visit_str`.
- Each body has three `R_X86_64_GOTPCRELX` fields: `_rjem_malloc`, `memcpy`, `alloc::raw_vec::handle_error`.
  `verify.py` reads the GOT slot of each field in #115 and requires that one source symbol maps to one slot in both
  functions: `_rjem_malloc` to `0x6355830`, `handle_error` to `0x141e264`, `memcpy` to the dynamic import.
  The relocation values in `records.json` therefore come from the target GOT, not from a link of ours.

## Limits and near misses

- `visit_seq` over `SeqDeserializer<Copied<slice::Iter<u8>>>` at `0x3f475f0`, `visit_seq` over
  `rmp_serde::decode::SeqAccess` at `0x3f47770` and the caller `any_inner` at `0x333c8c0` are not
  matched or registered here. In this build the rmp `visit_seq` calls the u8 reader directly, while #115 calls it
  through the GOT; the other `visit_seq` differs in register allocation. A build with `-Zshare-generics=yes`
  did not reproduce either.
- The bodies depend only on `serde_bytes`, the `rmp_serde` error type and the allocator. The MultiSigVecData
  stand-in fields in `main.rs`, taken from RE-010-i3912-multisig-bytes-field, only make the instances exist.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

```sh
python3 research/work-items/RE-002-node115-vendored-p16-bytebuf-visitor/verify.py
python3 tests/test_vendored_p16_bytebuf_visitor_115.py
cd research/work-items/RE-002-node115-vendored-p16-bytebuf-visitor && sha256sum -c MANIFEST.sha256
```

`verify.py` builds the crate twice in fresh target directories under `work/`, with all crates from
in-repository path patches and `--offline --locked`. It requires identical results, compares, and rejects seven
corruptions: flipped opcode, flipped target bytes, short body, swapped bodies, missing relocations and wrong
relocation kind. `--write` refreshes `bodies.bin` and `records.json`. [offline.log](offline.log) is the raw output.
