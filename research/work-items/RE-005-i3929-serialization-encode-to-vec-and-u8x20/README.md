# RE-005-i3929-serialization-encode-to-vec-and-u8x20: Match 7 node #115 `bincode_fork` `encode_to_vec` and `[u8; 20]` FDEs (+2,075 B)

- Component ID: `serialization` (`z_forks/bincode-fork`, #3929)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`105,896,032` bytes)
- Source commit / reference commit: `main` (`4f10ddce8`), `rustc 1.95.0 (59807616e 2026-04-14)`, `#![forbid(unsafe_code)]`, `opt-level=3`, `overflow-checks=yes`, `lto=thin`, `tikv-jemallocator = 0.6.0`
- Claim status: observation (7 complete `.eh_frame` `.text` FDEs matched at 100.00% relocation-qualified compiled-byte identity with 0 non-relocation diffs; no full-component `identity` gate claimed yet)
- Scope included and excluded:
  - Included: 6 previously unmatched `bincode_fork::encode_to_vec` two-pass (`SizeWriter` -> `Vec::with_capacity` -> `VecWriter`) generic wrappers (`0x232bc10`, `0x5822f70`, `0x58230c0`, `0x5823480`, `0x5823750`, `0x58241f0`) and 1 previously unmatched CGU-1 `<[u8; 20] as Encode>::encode::<EncoderImpl<VecWriter, Configuration>>` FDE (`0x2787fd0`).
  - Excluded: captured binary execution, caller-specific composite `Encode`/`Decode` implementations, and full `serialization` `identity` gate closure.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20/rebuild.py --self-test
(cd research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_serialization_i3929_encode_to_vec_115.py
```

Full offline rebuild from clean-room Rust sources (`bincode_fork.rs`, `caller_a.rs`, `app.rs`):

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20/rebuild.py --generate --self-test
```

## Evidence

All 7 windows are exact, disjoint `.eh_frame` `.text` FDEs in `artifacts/node/115/hl-node` with `0` non-relocation differences and `0` overlaps with existing `research/byte-windows.json` entries:

| FDE start | FDE end | Length | Template | Raw-equal | Relocs | Non-reloc diffs |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| `0x232bc10` | `0x232bd57` | 327 B | `encode_to_vec_val` (CGU 1 spilled `&T`) | 297/327 | 8 | 0 |
| `0x2787fd0` | `0x2788046` | 118 B | `encode_u8_array` (`[u8; 20]` `VecWriter` CGU 1) | 114/118 | 1 | 0 |
| `0x5822f70` | `0x58230b7` | 327 B | `encode_to_vec_val` (CGU 2 spilled `&T` #1) | 303/327 | 8 | 0 |
| `0x58230c0` | `0x5823207` | 327 B | `encode_to_vec_val` (CGU 2 spilled `&T` #2) | 301/327 | 8 | 0 |
| `0x5823480` | `0x58235c7` | 327 B | `encode_to_vec_val` (CGU 2 spilled `&T` #3) | 301/327 | 8 | 0 |
| `0x5823750` | `0x5823892` | 322 B | `encode_to_vec_ref` (CGU 2 direct `&T`) | 296/322 | 8 | 0 |
| `0x58241f0` | `0x5824337` | 327 B | `encode_to_vec_val` (CGU 2 spilled `&T` #4) | 303/327 | 8 | 0 |

- Total new first-party `serialization` coverage: **7 FDEs, 2,075 B** (`1,915 / 2,075 = 92.29%` raw-equal unlinked, `49` x 4-byte relocation spans, `1,879 / 1,879 = 100.00%` non-relocation bytes equal).
- Key structural recovery:
  - Scoping `SizeWriter` inside `{ let mut size_writer = EncoderImpl { writer: SizeWriter::default(), config }; ... }` allows stack-slot reuse (`sub rsp, 0x50` / `0x58`), reproducing both the `322 B` direct-`&T` (`0x5823750`) and `327 B` spilled-`&T` (`0x232bc10`, `0x5822f70`, `0x58230c0`, `0x5823480`, `0x58241f0`) two-pass `bincode_fork::encode_to_vec` variants including jemalloc `malloc`/`sdallocx` and unwind landing pad.
  - Polymorphic `RawVecInner::reserve` calls (`caller_a.rs`) reproduce CGU-1 `0x2787fd0` (`118 B`, identical to CGU-2 `0x58221e0` modulo its single `reserve_one` call relocation).

## Implementation and comparison

- Clean-room `#![forbid(unsafe_code)]` Rust sources: `bincode_fork.rs`, `caller_a.rs`, `app.rs`.
- Compiled object bodies are stored in `bodies.bin` and indexed with exact `R_X86_64_*` 4-byte relocation spans in `records.json`.
- Negative/corruption controls verified by `rebuild.py --self-test`:
  - `1,879 / 1,879` non-relocation 1-bit flips rejected.
  - `49 / 49` `+8`-byte relocation offset shifts rejected.
  - `7 / 7` 1-byte extent truncations rejected.

## Results and limitations

- New `serialization` first-party FDEs: `7` (`+2,075 B`, raising `serialization` from `62` windows / `14,373 B` to `69` windows / `16,448 B`).
- No `identity` gate flip is requested here.
- Next steps: (1) place relocations across existing first-party `serialization` windows to convert relocation-qualified bytes to 100% raw-equal, and (2) match remaining unmatched `bincode_fork` `decode_from_slice` / `Vec` / `SizeWriter` / `BTreeMap` encoder/decoder FDEs.
