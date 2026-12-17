# RE-001-i3906-foundation-l1map-drops-wave1

- **Issue:** #3906 (`foundation`, `base/src/l1_map.rs`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Toolchain / Profile:** `rustc 1.95.0`, `edition=2024 opt-level=3 overflow-checks=true lto=thin codegen-units=16`, `#![forbid(unsafe_code)]`
- **Matched FDEs:** `425` strictly disjoint first-party `foundation` `L1Map` `drop_in_place` FDEs across `28` clean-room Rust templates
- **Total Bytes:** `23,417 B` (`19,689 / 19,689 B` non-relocation exact, **`0` diffs**)
- **Zero-Peeking Relocation Placement:** `483 / 932` relocations placed (`449` per-instance direct callees honestly masked) -> **`21,847 / 23,417 B` (`93.30%`) raw-equal**
- **Bodies SHA-256:** `1799846c34a62f16fa1e782c17412283d2ab284748bce2fd7f3bb136c4f8c57f`

## Zero-Peeking Relocation Sources

- `_Unwind_Resume@PLT` = `0x63f0a50` — resolved directly from ELF `.rela.plt` + `.plt` (`0` `.text` reads).
- `_rjem_sdallocx@GOT` = `0x64df4a0` — resolved from held-out disjoint registered `RE-001-node115-foundation-map-bulk` witness `0x18943d0` (`94 B`, `witness_vas ∩ target_vas = ∅`).

## Size Distribution

| FDE Size (B) | Count | Total Bytes |
| ---: | ---: | ---: |
| `504` | `7` | `3,528` |
| `500` | `3` | `1,500` |
| `125` | `4` | `500` |
| `102` | `10` | `1,020` |
| `61` | `6` | `366` |
| `57` | `2` | `114` |
| `45` | `13` | `585` |
| `44` | `21` | `924` |
| `43` | `217` | `9,331` |
| `40` | `11` | `440` |
| `39` | `131` | `5,109` |

## Negative Controls

- `corrupted_non_reloc_byte`: 1-byte flip on a `504 B` body -> detected (`1` non-reloc diff).
- `corrupted_placed_got_reloc`: `+4` perturbation on `_rjem_sdallocx@GOT` -> detected (reduced `raw_equal_bytes`).
- `corrupted_placed_plt_reloc`: `+4` perturbation on `_Unwind_Resume@PLT` -> detected (reduced `raw_equal_bytes`).
- `cross_stride_template_mismatch`: distinct `39 B` stride template vs mismatched target -> detected (`> 0` non-reloc diffs).
