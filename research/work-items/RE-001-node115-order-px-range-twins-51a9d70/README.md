# RE-001: node #115 `l1` Order Price-Range Wire Validator Twins (`0x51a9d70` `SpotMeta` + `0x51aa240` `PerpMeta`, `+2,454 B`, `100.00%`, `NO-LSDA`)

Static ELF analysis and clean-room `rustc 1.95.0 (59807616e 2026-04-14)` reconstruction of two adjacent monomorphizations of first-party `l1` generic order price-range wire validation (`parse_range<M: Meta>`) in Linux x86-64 `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The captured binary is only parsed, never executed.

## Target Twins (`+2,454 B` combined, `NO-LSDA`)

| Twin | Extent | Bytes | FDE / CIE | Direct Callers (`#115`) | Price Scaler Callee | Non-Reloc Match | Relocs |
|---|---|---:|---|---|---|---|---|
| `SpotMeta` | `0x51a9d70..0x51aa23b` | `1,227 B` | FDE `#101358` (`0xf5bf3c`), CIE `0xca6ed8` (`zR`, `NO-LSDA`) | `0x57c9df9`, `0x57ca794`, `0x57cac84` | `0x5a00b00` (`FDE #116354`) | **`1,211 / 1,211 B` (`100.00%`)** | `4 / 4` exact |
| `PerpMeta` | `0x51aa240..0x51aa70b` | `1,227 B` | FDE `#101359` (`0xf5bf8c`), CIE `0xca6ed8` (`zR`, `NO-LSDA`) | `0x57c9b37`, `0x57ca29e`, `0x57cb26e` | `0x5a00cc0` (`FDE #116355`) | **`1,211 / 1,211 B` (`100.00%`)** | `4 / 4` exact |

Both compiled bodies are stored as plain UTF-8 hex (`body_spot.hex`, `body_perp.hex`). Across both twins:
- **Combined extent:** `2,454 / 2,454 B` (`+0 B`).
- **Combined non-relocation bytes:** **`2,422 / 2,422 B` (`100.00%`, `relocation_qualified = True`, `non_relocation_difference_offsets = []`)** (`raw_equal = 1,213 / 1,227 B` each).
- **Relocations (`4 / 4` per twin, `8 / 8` total):**
  - `+0x68` and `+0x10a`: `R_X86_64_GOTPCREL` -> GOT `0x64e4e60` (`R_X86_64_RELATIVE` -> `0x43099f0`, cross-crate decimal string parser).
  - `+0xab` and `+0x14d`: `R_X86_64_PLT32` -> `0x5a00b00` (`SpotMeta` decimal-to-px) / `0x5a00cc0` (`PerpMeta` decimal-to-px).
- **Unwind:** Exact `36`-op `DW_CFA_*` program (`0x4c B` FDE, peak `cfa=rsp+464`), `NO-LSDA` on both target and compiled `.o`.
- **Hygiene:** `#![forbid(unsafe_code)]` on both workspace crates (`dec`, `order_px_range_51a9d70`), `0` external registry crates (`Cargo.lock` has `0` registry sources), `0` `-C llvm-args`.

## Observed Behavior & Stand-Ins

1. Takes `(wire: &RangeWire, asset: usize, side: Side, ref_px: Px, meta: &M) -> Result<ParsedRange, Error>`.
2. Rejects wires where both `first` (`Option<(Unvalidated<String>, bool)>`, niche `0x8000000000000000` at `+0x00`) and `second` (`Option<Unvalidated<String>>`, niche `0x8000000000000000` at `+0x20`) are `None` with `Error` tag `0xdb`.
3. Validates each present string length `< 101` (else returns `Error` tag `0x158` retaining `&String`), parses via `0x43099f0` (`parse_decimal`), and scales via `M::decimal_to_px` (`0x5a00b00` for `SpotMeta`, `0x5a00cc0` for `PerpMeta`).
4. When `second` (`px2`) is `Some`, enforces directional strict bound against `px1` (error `0xd9`) if `first` is `Some`, or against `ref_px` (error `0xda`) if `first` is `None`: `Bid` requires `px2 > bound`, `Ask` requires `px2 < bound`.
5. `dec::Error`, `dec::parse_decimal`, `SpotMeta::decimal_to_px`, and `PerpMeta::decimal_to_px` are layout- and ABI-equivalent stand-ins; only the `0x51a9d70` and `0x51aa240` bodies are claimed.

## Reproduce

```sh
d=research/work-items/RE-001-node115-order-px-range-twins-51a9d70
cargo test --offline --locked --manifest-path "$d/harness/Cargo.toml"
python3 "$d/verify.py" --rebuild --controls
python3 "$d/verify.py" --check --controls
python3 -m unittest tests/test_order_px_range_twins_51a9d70_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
