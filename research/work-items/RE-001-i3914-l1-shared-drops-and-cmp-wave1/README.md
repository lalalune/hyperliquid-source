# RE-001 #3914 · Node #115 `l1-shared` Drop & Comparison Wave 1 (`+8` FDEs / `+583 B`, `3` Newly 100% Raw-Equal)

Target binary: Linux x86-64 `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All verification is static and offline; the captured node binary is never executed.

## Scope

Independently reconstructs **8 previously uncompared, zero-overlap first-party FDEs
(`+583 B`: 5 `l1-shared` `#3914` + 3 `action-wire` `#3912`; see Ownership correction)** in clean-room
`#![forbid(unsafe_code)]` Rust using offline-locked `tikv-jemallocator = "=0.6.0"`,
compiled deterministically with `cargo +1.95.0 --release --offline --locked`.

| FDE VA | Size (B) | Component | Placed/Total Relocs | Status | Semantics |
| --- | ---: | --- | ---: | --- | --- |
| `0x4dfa750..0x4dfa784` | 52 | `l1-shared` | 2/2 | **100.00% raw-equal** | `drop_in_place::<(String, Vec<[u8; 16]>)>` (CGU 1) |
| `0x51c6bc0..0x51c6bf4` | 52 | `l1-shared` | 2/2 | **100.00% raw-equal** | `drop_in_place::<(String, Vec<[u8; 16]>)>` (CGU 2) |
| `0x5b16d00..0x5b16d42` | 66 | `l1-shared` | 2/5 | `0` non-reloc diffs | `drop_in_place::<PairDrop240>` |
| `0x38f7430..0x38f7476` | 70 | `l1-shared` | 1/2 | `0` non-reloc diffs | `drop_in_place::<Err70>` (niche-packed `String` + `DropPtr` + 3 units) |
| `0x3d0aa30..0x3d0aa76` | 70 | `action-wire` | 1/2 | `0` non-reloc diffs | `drop_in_place::<Err70>` (`action-wire` twin) |
| `0x532fe30..0x532fe7a` | 74 | `action-wire` | 1/2 | `0` non-reloc diffs | `<(String, Sub) as PartialEq>::eq` |
| `0x532ee30..0x532ee8e` | 94 | `action-wire` | 1/2 | `0` non-reloc diffs | `<(String, Sub) as Ord>::cmp` |
| `0x5429c60..0x5429cc9` | 105 | `l1-shared` | 1/1 | **100.00% raw-equal** | `<(u8, u64, Option<String>) as PartialEq>::eq` |
| **Total** | **583** | **5 `l1-shared` + 3 `action-wire`** | **11/18** | **3 newly 100% raw-equal (`209 B`), `0` non-reloc diffs** | |

## Zero-Peeking Relocation Placement

All 11 placed relocations resolve uniquely from ELF dynamic tables without peeking
target `.text`:
- `_rjem_sdallocx@got` (`0x64df4a0`, `.rela.dyn` `R_X86_64_RELATIVE` -> `0x635de30`)
- `core::panicking::panic_in_cleanup@got` (`0x64df4c0`, `.rela.dyn` `R_X86_64_RELATIVE` -> `0x1680cab`)
- `bcmp@got` (`0x64df9f8`, `.rela.dyn` `R_X86_64_GLOB_DAT`)
- `memcmp@got` (`0x64dfb50`, `.rela.dyn` `R_X86_64_GLOB_DAT`)
- `_Unwind_Resume@plt` (`0x63f0a50`, `.dynsym` + `.rela.plt` + `.plt`)

The remaining 7 internal first-party drop/eq/cmp call targets are honestly preserved
as surviving relocation masks.

## Reproduce

```sh
python3 research/work-items/RE-001-i3914-l1-shared-drops-and-cmp-wave1/verify.py --double-build --rust-tests --stage-check
python3 -O -m unittest -v tests/test_l1_shared_i3914_drops_and_cmp_wave1_115.py
(cd research/work-items/RE-001-i3914-l1-shared-drops-and-cmp-wave1 && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: See `offline.log` for double-build determinism, `cargo +1.95.0 test --offline --locked`,
negative controls (wrong digest, 8/8 +4B shift, 11/11 +8B reloc shift, 8/8 1-bit flip),
staged `byte_progress.load_coverage`, `unittest -O`, and `MANIFEST.sha256`.

## Ownership correction (2026-12-18)

RE-001-node115-function-owners (owners.tsv.gz) shows that three placeholder names in this packet were not real types:

- 0x532fe30 has the same code and the same call destination (L1Map eq 0x2e3b250) as action-wire's
  OutcomeDeployAction PartialEq::eq at 0x262f480, so it is that instance emitted twice. It is now action-wire.
  Its exact copy node115-xcopy-4e1a6a0 moves with it.
- 0x4dfa750 and 0x51c6bc0 have the same code and destinations as 0x148aa10, a core drop_in_place registered under
  dependency rust-core. They keep component l1-shared and now carry dependency rust-core.
- 0x38f7430 and its twin 0x3d0aa30 are the first slot of a vtable (core drop glue). They now carry dependency
  rust-core, as does the exact copy node115-xcopy-50f0690.

Labels now describe the layout instead of the invented names PairStrVec16, Err70 and StrSub. bodies.bin is unchanged;
records.json changes only in labels and the one component. No window is added and no byte is newly credited.

Second pass the same day, from a raw scan of .text for e8/e9 rel32 references (callers.log):

- 0x532ee30 (Ord::cmp of a String plus L1Map<48B entry> struct; it tail-calls foundation's L1Map<48B> cmp 0x4e03330) is
  reached only by the jmp at 0x542f6ea inside action-wire's OutcomeDeployOperation::cmp 0x542f600. It is now action-wire.
- 0x5b16d00 has nine call sites: five core drop glue bodies (0x4df1d60, 0x4f30ed0, 0x51bc410, 0x594fb30, 0x5b183c0), one
  rmp_serde body (0x5988230) and three foundation L1Map row builders and decoders (0x4db49d0, 0x59b0890, 0x59c1cf0); none is
  l1-shared. It is drop glue of the 0x130-byte row and now carries dependency rust-core.
- 0x5429c60 is called once, from 0x5379fb2 inside 0x5378220 (raw_signature_tracker.rs:231). It stays l1-shared.

The labels no longer use the invented names PairDrop240, StrSub and OptStrU64U8.
