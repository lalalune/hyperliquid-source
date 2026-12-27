# RE-001-node115-bole-legs-usdc-5a090d0-2d27720

Static binary witness and clean-room `rustc 1.95.0` reconstruction of node `#115` first-party NO-LSDA twin FDEs:
- **`0x5a090d0..0x5a09428`** (`856 B`, file offset `0x5a080d0`, FDE `#116391` at `0xfc07a4`, CIE `0xca6ed8`, NO-LSDA, callers `0x54b4852` in FDE `#106753` and `0x54c0ddb` in FDE `#106754`)
- **`0x2d27720..0x2d27a78`** (`856 B`, file offset `0x2d26720`, FDE `#39952` at `0xd91d28`, CIE `0xca6ed8`, NO-LSDA, caller `0x2be9260` in FDE `#37807`)

**Combined matched extent:** `2 x 856 B = 1,712 B` (`1,632 / 1,632 B` non-relocation bytes = `100.00%`, `0` non-reloc diffs on both twins).

## Identity & Scope

- **Target Binary:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Semantic Role:** First-party BoLe (`l1/src/bole/`) per-side leg USDC summation (`SideMap::new(|side| ...)` over `legs[side]` calling `Reserves::reserve(token)?` via `L1Map::Small(VecDeque)` / `L1Map::Large(BTreeMap)`, `wei_to_usdc(wei, token, reserve.price, is_borrow, &state.spot_meta).ok_or(BoleErr::WeiToUsdc)?`, and `Usdc::add_reported(...)` at `l1/src/qtys/mod.rs:833:1`). The two FDEs are identical monomorphizations differing only in their `10 x 4 B` relocation operands (the two `Location` static entries `0x64b8010` vs `0x64511f8` both resolve to `"l1/src/qtys/mod.rs"` at `0x435910`, line `833`, col `1`).
- **Zero External Crates / Safe Rust / Standard Flags:** `0` external crates; `#![forbid(unsafe_code)]` on all 6 workspace crates (`bole_map`, `bole_base`, `bole_spot`, `bole_qtys`, `bole_l1`, `bole_bin`); standard `rustc 1.95.0 (59807616e 2026-04-14)` ThinLTO build (`-Csymbol-mangling-version=v0 -Csave-temps -Clinker=true`, zero `-C llvm-args` flags).

## Verification Metrics

- **Extent:** `856 / 856 B` exact on `0x5a090d0` AND `856 / 856 B` exact on `0x2d27720` (`+1,712 B` total)
- **Non-relocation equality:** `816 / 816 B` (`100.00%`, `relocation_qualified = true`, `non_relocation_difference_offsets = []`) on BOTH twins
- **Relocations:** `10 / 10` exact on BOTH twins (`BTreeMap::search_tree` x2 at `+0xa2`/`+0x235`, `VecDeque::binary_search_by` x2 at `+0xd6`/`+0x266`, `wei_to_usdc` GOT x2 at `+0x12b`/`+0x2c3`, `Location("l1/src/qtys/mod.rs", 833, 1)` x2 at `+0x161`/`+0x2f9`, `quantity_alert` GOT x2 at `+0x16a`/`+0x302`)
- **Unwind metadata:** `0x48 B` FDE, CIE `"zR"`, NO-LSDA, exact CFA row table (`rsp+160`) on BOTH twins
- **Negative controls:** `11 / 11` rejected live (`10 / 10` offline witness)

## Commands

```bash
python3 research/work-items/RE-001-node115-bole-legs-usdc-5a090d0-2d27720/verify.py --check --controls
python3 research/work-items/RE-001-node115-bole-legs-usdc-5a090d0-2d27720/verify.py --rebuild --controls
python3 -m unittest tests/test_bole_legs_usdc_5a090d0_2d27720_115.py
cargo test --offline --locked --manifest-path research/work-items/RE-001-node115-bole-legs-usdc-5a090d0-2d27720/harness/Cargo.toml
(cd research/work-items/RE-001-node115-bole-legs-usdc-5a090d0-2d27720 && sha256sum -c MANIFEST.sha256)
```
