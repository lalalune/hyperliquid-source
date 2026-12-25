# RE-009 #3910 · Storage `const-hex 1.14.0` and contract-encoder reference fixes

Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), read as static ELF data
and never executed.

## Question & Scope

[RE-009-i3910-storage-reference-check](../RE-009-i3910-storage-reference-check/README.md)
flagged four concrete harness errors across storage windows.
[RE-009-i3910-storage-reference-fixes](../RE-009-i3910-storage-reference-fixes/README.md)
closed the first three (7 windows, `3,008 B`). This packet closes the fourth concrete error —
`0x38dc850` (`1,101 B`) and `0x3916360` (`441 B`) calling `const-hex 1.20.0`'s `171 B`
`encode_inner` instead of `const-hex 1.14.0`'s `387 B` `encode_inner` (`0x4592490`) — together
with 6 further stand-in / codegen callee mismatches across those same two storage windows.

## Summary Result

**6 windows (`2,795 B`), `67` relocation fields (`65` non-cell + `2` writable `cell`):**
- **`64 / 65` non-cell references equal (`98.46%`), `+2` `cell`, `0` `position`, `0` `callees`, `1` `other`.**
- **`5 / 6` windows at `100.00%` non-cell reference equality** (including `0x38dc850`, newly `26/26`).
- On the two primary storage windows (`0x38dc850`, `0x3916360`), equal non-cell references rise
  from **`29 / 38`** (`96d33eee31` baseline) to **`37 / 38`** (**`+8` fixed out of `9` total diffs**).

| Window | Bytes | Baseline (`96d33eee31`) | This packet | Fixed callees | Remaining diff |
|---|---:|---:|---:|---|---|
| `0x38dc850` (`base::records::put`) | 1,101 | `21 / 26` | **`26 / 26` (`100%`)** | `0x3d3f240` (`FixedBytes<32>`), `0x4592490` (`const-hex 1.14.0`), `0x38f6c90` (`io::Error` drop), `0x14c37f0` (`Liner::line`), `0x43cd0e0` (`Debug::fmt`) | none |
| `0x3916360` (`StoredCode::serialize`) | 441 | `8 / 12` | **`11 / 12` (`91.7%`)** | `0x4592490` (`const-hex 1.14.0`), `0x4199e30` (`rmp_serde::Serializer::serialize_bytes` `332 B`), `0x43cd0e0` (`Debug::fmt`) | `0x9e` `write_str` (`1,112 B` vs `1,270 B` `0x41c6110`) |
| `0x4592490` (`const_hex::encode_inner`) | 387 | — | **`11 / 11` + `1` cell (`100%`)** | `const-hex 1.14.0` from repo archive (`4b0485ba…`) | none |
| `0x3d3f240` (`FixedBytes<32>::serialize`) | 239 | — | **`5 / 5` + `1` cell (`100%`)** | `alloy-primitives 1.7.3` | none |
| `0x38f6c90` (`drop_in_place<io::Error>`) | 206 | — | **`5 / 5` (`100%`)** | ThinLTO + `tikv-jemallocator 0.6.0` | none |
| `0x43cd0e0` (`core::fmt::num::Debug::fmt`) | 421 | — | **`6 / 6` (`100%`)** | default ThinLTO (without `-inline-threshold=160`) | none |

## Build Provenance & Hygiene

- All harness Rust code uses `#![forbid(unsafe_code)]` (`base`, `frame_probe`, `code_probe`).
- 100% offline, `--locked`, empty `CARGO_HOME`, built strictly from existing repository
  `src/**/vendor/` crates plus the already-committed
  [const-hex-1.14.0.crate](../RE-002-i11387-const-hex-release-ambiguity/sources/const-hex-1.14.0.crate)
  (SHA-256 `4b0485bab839b018a8f1723fc5391819fea5f8f0f32288ef8a735fd096b6160c`). Only the unused
  optional `proptest` / `[dev-dependencies]` metadata lines in the unpacked temporary
  `const-hex-1.14.0/Cargo.toml` are stripped at build time; every `.rs` source file in
  `const-hex-1.14.0` is untouched.
- Zero vendored crate directories are duplicated in this packet.

## Verification & Controls

```sh
python3 -B research/work-items/RE-009-i3910-storage-const-hex-reference-fixes/verify.py --check --double-build
python3 -O -B -m unittest -v tests.test_storage_i3910_const_hex_reference_fixes_115
```

- **Rust unit tests (`cargo +1.95.0 test --release --offline --locked`)**: 4 behavior tests
  covering JSON framing with trailing `\n` and `0x`-prefixed original bytecode, MessagePack
  binary boundaries (`0`, `1`, `255`, `256`, `65535`, `65536`), EIP-7702 delegation validation,
  and human-readable hex serialization.
- **Compiled source negative controls**:
  - `neg_const_hex_120`: swaps `const-hex 1.14.0` to repo-vendored `const-hex 1.20.0` and
    proves `0x4592490` disappears while both `0x38dc850+0x163` and `0x3916360+0x89` downgrade
    from `code` (`387 B`) to `other` (`171 B`).
  - `neg_line_stub`: replaces `Liner::line` (`0x14c37f0`) with a stand-in stub and proves
    `0x38dc850+0x29b` downgrades from `code` to `other`.
- **Byte/record mutation controls**: `byte_flip`, `reloc_drop`, `class_forgery`, `dest_shift`
  — all rejected.
- **Scope note**: This packet proves reference-level agreement on these 6 windows; it does not
  claim whole-ELF or whole-`storage` `identity`.
