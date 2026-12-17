# RE-012-i3911-wire-signature-bincode-encoders

- **Target:** Linux x86-64 `hl-node` `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, `105,896,032` bytes)
- **Component / Issue:** `transport` (`#3911`)
- **Toolchain:** `rustc +1.95.0` (`--edition=2021 -C overflow-checks=yes -C opt-level=3 -C embed-bitcode=yes -C lto=thin`), **zero external Cargo dependencies**, `#![forbid(unsafe_code)]`.

## Newly Reconstructed Uncompared `#115` FDEs (`+621 B`, 0 Registry Overlaps)

| Target FDE | Bytes | Symbol / Semantics | Relocs Placed | Raw-Equal | Non-Reloc Diffs |
| --- | ---: | --- | ---: | ---: | ---: |
| `0x2cd80f0..0x2cd8262` | `370` | `<(U256, U256, &u8) as bincode::Encode>::encode` | `9 / 9` (`8× 0x2935e30`, `1× 0x231e050`) | `370 / 370 B` (100.00%) | `0` |
| `0x232d9e0..0x232dadb` | `251` | `<Vec<WireSignature> as bincode::Encode>::encode` (`transport` disjoint FDE) | `2 / 2` (`1× 0x2935e30`, `1× 0x2cd80f0`) | `251 / 251 B` (100.00%) | `0` |
| **Total** | **`621`** | **2 brand-new uncompared FDEs** | **`11 / 11`** | **`621 / 621 B` (100.00%)** | **`0`** |

## Zero-Peeking Relocation Placement

- `varint_encode_u64` (`0x2935e30`) is taken strictly from the held-out `foundation` registry entry `node115-w2-thinlto-2935e30`.
- `RawVecInner::do_reserve_and_handle` (`0x231e050`) is taken strictly from the held-out `foundation` registry entry `node115-coll-w12-231e050`.
- `<(U256, U256, &u8) as Encode>::encode` (`0x2cd80f0`) is the sibling function matched in this packet.
- Target `.text` bytes are never read during compilation or relocation placement; they are consulted only after placement for exact raw-equality verification and negative controls.

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3911-wire-signature-bincode-encoders/verify.py --check --double-build --stage-check
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_transport_i3911_wire_signature_bincode_encoders_115.py
```
