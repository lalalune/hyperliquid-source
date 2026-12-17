# RE-005-i3907-serialization-vec-decoders-and-encoders-wave3

Clean-room `#![forbid(unsafe_code)]` Rust `1.95.0` (`opt-level=3`, `overflow-checks=true`, `lto="thin"`) reconstruction of **4 brand-new, strictly disjoint first-party `serialization` (`#3907`) FDEs (`+2,459 B`, `0` non-relocation differences)** against Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Coverage Summary

| Window ID | Target VA | Size | Relocs Placed (Zero-Peeking) | Raw-Equal Bytes | Non-Reloc Diffs | Semantics |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `node115-fp-i3907-ser-size-ref-enum-two-arcs-4fb5ae0` | `0x4fb5ae0..0x4fb5ce0` | `512 B` | `9 / 13` | `496 / 512 B` (`96.88%`) | `0` | `<&EnumTwoArcs as bincode_fork::Encode>::encode::<SizeWriter>` |
| `node115-fp-i3907-ser-encode-to-vec-sized-pair40-58239f0` | `0x58239f0..0x5823bb8` | `456 B` | `10 / 11` | `453 / 456 B` (`99.34%`) | `0` | `bincode_fork::encode_to_vec_sized::<Pair40>` |
| `node115-fp-i3907-ser-decode-vec-with-elem40-arc-5824840` | `0x5824840..0x5824b5b` | `795 B` | `14 / 16` | `789 / 795 B` (`99.25%`) | `0` | `bincode_fork::decode_vec_with::<Elem40WithArc>` |
| `node115-fp-i3907-ser-decode-vec-with-arc-dyn-5824c60` | `0x5824c60..0x5824f18` | `696 B` | `14 / 16` | `690 / 696 B` (`99.14%`) | `0` | `bincode_fork::decode_vec_with::<Arc<Box<dyn Send + Sync>>>` |
| **Total** | **4 FDEs** | **`2,459 B`** | **`47 / 56`** | **`2,428 / 2,459 B` (`98.74%`)** | **`0`** | **100% first-party `serialization`** |

## Strictly Zero-Peeking Relocation Placement

`place_zero_peeking()` never receives target `.text` bytes. Every placed displacement is derived exclusively from:
- ELF `.plt` stub resolution (`_Unwind_Resume`),
- Unique ELF `.got` `R_X86_64_RELATIVE` slot resolution targeting registered `foundation` witnesses (`_rjem_malloc`, `_rjem_sdallocx`, `alloc::raw_vec::handle_error`, `panic_in_cleanup`, `panic_const_add_overflow`, `panic_const_sub_overflow`, `Arc::drop_slow`), and
- Direct `R_X86_64_PLT32` displacements to strictly disjoint already-registered Node `#115` windows (`varint_encode_u64` SizeWriter/VecWriter, `<u32 as Encode>::encode`, `<u64 as Decode>::decode`, `RawVecInner::do_reserve_and_handle`, `drop_in_place<Vec<Elem40>>`, `drop_in_place<Vec<Arc<Box<dyn Send + Sync>>>>`, `Header376Niche::encode`, `QcObj::encode`, `TxVec::encode`).

The 9 remaining relocations are unregistered `.rodata`/`.data.rel.ro` panic `Location`/const pointers (7) and ICF-shared `RawVec::grow_one` GOT slots with `>1` `.got` entries (2), intentionally left unplaced to preserve strict zero-peeking soundness.

## Verification

```bash
cargo +1.95.0 test --manifest-path research/work-items/RE-005-i3907-serialization-vec-decoders-and-encoders-wave3/Cargo.toml --offline --locked
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-005-i3907-serialization-vec-decoders-and-encoders-wave3/rebuild.py --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_serialization_i3907_vec_decoders_and_encoders_wave3_115.py
```
