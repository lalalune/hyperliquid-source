# RE-001-i3906-foundation-l1map-drops-wave2

- **Issue:** #3906 (`foundation`, `base/src/l1_map.rs`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Toolchain / Profile:** `rustc 1.95.0`, `edition=2024 opt-level=3 overflow-checks=true lto=thin codegen-units=16`, `#![forbid(unsafe_code)]`
- **Matched FDEs:** `260` strictly disjoint first-party `foundation` `L1Map` `drop_in_place` FDEs across `60` clean-room Rust templates
- **Total Bytes:** `55,510 B` (`50,482 / 50,482 B` non-relocation exact, **`0` diffs**)
- **Zero-Peeking Relocation Placement:** `686 / 1257` relocations placed (`571` per-instance direct callees honestly masked) -> **`53,682 / 55,510 B` (`96.71%`) raw-equal**
- **Bodies SHA-256:** `046367137f77db89ebdde9557bb38a8454ed9ead15bf551b14b80915424dda18`

## Zero-Peeking Relocation Sources

- `_Unwind_Resume@PLT` = `0x63f0a50` — resolved directly from ELF `.rela.plt` + `.plt` (`0` `.text` reads).
- `_rjem_sdallocx@GOT` = `0x64df4a0` — resolved from held-out disjoint registered `RE-001-node115-foundation-map-bulk` witness `0x18943d0` (`94 B`, `witness_vas ∩ target_vas = ∅`).

## Size Distribution

| FDE Size (B) | Count | Total Bytes |
| ---: | ---: | ---: |
| `302` | `8` | `2,416` |
| `300` | `8` | `2,400` |
| `294` | `63` | `18,522` |
| `270` | `8` | `2,160` |
| `268` | `2` | `536` |
| `235` | `53` | `12,455` |
| `208` | `22` | `4,576` |
| `200` | `5` | `1,000` |
| `187` | `11` | `2,057` |
| `175` | `1` | `175` |
| `173` | `2` | `346` |
| `171` | `13` | `2,223` |
| `169` | `7` | `1,183` |
| `155` | `13` | `2,015` |
| `108` | `2` | `216` |
| `105` | `6` | `630` |
| `101` | `12` | `1,212` |
| `74` | `6` | `444` |
| `70` | `6` | `420` |
| `44` | `11` | `484` |
| `40` | `1` | `40` |

## Negative Controls

- `corrupted_non_reloc_byte`: 1-byte flip on a `294 B` body -> detected (`1` non-reloc diff).
- `corrupted_placed_got_reloc`: `+4` perturbation on `_rjem_sdallocx@GOT` -> detected (reduced `raw_equal_bytes`).
- `corrupted_placed_plt_reloc`: `+4` perturbation on `_Unwind_Resume@PLT` -> detected (reduced `raw_equal_bytes`).
- `cross_stride_template_mismatch`: distinct `235 B` stride template vs mismatched target -> detected (`> 0` non-reloc diffs).
