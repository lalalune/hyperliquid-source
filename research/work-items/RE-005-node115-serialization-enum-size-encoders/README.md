# RE-005 — Node #115 first-party enum `SizeWriter` encoders (`0x58200f0`, `0x2cd6aa0`, `0x542cfc0`)

- **Target:** `artifacts/node/115/hl-node` (Linux x86-64 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Compiler:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 -Copt-level=3 -Coverflow-checks=on -Clto=thin -Ccodegen-units=4`.
- **Component & Attribution:** `serialization` (issue `#3907`) — all 3 FDEs are **first-party** clean-room enum encoders registered in `research/byte-windows/fp-serialization.json`.
- **Scope & Match Basis:** **Relocation-qualified (`normalized_only`)** for 3 previously unregistered `serialization`-owned `.eh_frame` FDEs totalling **2,371 B** (`0` non-relocation byte diffs across all 80 relocation sites; bodies stay unlinked, no raw-equal claim).

## Observed Target FDEs

| FDE Start..End | Bytes | Relocs | Model | Key Target Callees |
| --- | ---: | ---: | --- | --- |
| `0x58200f0..0x5820408` | 792 | 29 | 6-variant outer enum (`Vec<u8>` niche discriminant, `V0 { bytes, inner: InnerEnum3, round }`, `V1 { b: PairUsize, a }`, `V2..V5` unit) using `usize`/outlined `u32` varints | `0x58220e0`, `0x5822b90`, `0x5ab7ae0`, `0x5b57090`, `0x5b3e300` |
| `0x2cd6aa0..0x2cd6dd1` | 817 | 16 | Same 6-variant outer / 3-variant inner enum compiled with byte-ordered `u64` varint (`0x29360e0`), inline `u32` fast path, and outlined `[u8; 32]` (`0x27880f0`) | `0x29360e0`, `0x2702730`, `0x27880f0`, `0x232d750`, `0x2a01180` |
| `0x542cfc0..0x542d2ba` | 762 | 35 | `<Box<Enum12> as Encode>::encode<Sizer>`: 12-variant `#[repr(usize)]` enum with boxed payloads, `Head { h: OutHash32, n: usize }`, `Box<[Elem432]>`, `Box<Arc<Vec<u8>>>`, and 4 unit variants | `0x58220e0`, `0x581ec90`, `0x4e09dd0`, `0x5822b90`, `0x5822370`, `0x4fb6130` |

## Observations vs Inferences

- **Observations (binary-grounded):**
  - Exact `.eh_frame` FDE extents (`792 B`, `817 B`, `762 B`), jump-table `.rodata` targets, 1-byte `.rodata` constant operands, `.data.rel.ro` panic locations, `.got` `panic_const_add_overflow` slots, and all outbound `PLT32` call targets (`0x2a01180` and `0x4e09dd0` match FDEs registered in `RE-005-node115-serialization-size-frontier-wave1`).
  - Zero non-relocation byte differences across all three rebuilt `.rcgu.o` text sections.
- **Inferences (placeholder names):**
  - Type names (`Enum6`, `InnerEnum3`, `V0Data`, `V1Data`, `Enum12`, `Head`, `OutHash32`, `PairUsize`, `Big0`, `State4e09`, `Elem432`) are structural clean-room names reflecting observed layouts and field-encoding order, not recovered upstream identifiers.
- **Remaining unknowns / open gates:**
  - Relocations are verified against target sections and `.eh_frame` FDE starts, not linked/placed; independent placement + `.eh_frame`/LSDA parity remain open for `identity: true`.

## Verification

```bash
python3 research/work-items/RE-005-node115-serialization-enum-size-encoders/rebuild.py --rebuild
python3 research/work-items/RE-005-node115-serialization-enum-size-encoders/rebuild.py --check
python3 research/work-items/RE-005-node115-serialization-enum-size-encoders/rebuild.py --negatives
python3 -m unittest tests/test_serialization_enum_size_encoders_115.py
```

Negative controls verify 5 independent rejections: swapped field order in `Enum6::V0`, cross-target `enum6_usize` vs `0x2cd6aa0`, cross-target `enum6_ordered` vs `0x58200f0`, unboxed `&Enum12` vs `0x542cfc0`, and a 1-bit flip in `bodies.bin`.
