# RE-001-node115-trade-dir-override-45295b0

Static binary witness and clean-room `rustc 1.95.0` reconstruction of node `#115` FDE `0x45295b0..0x45299cb` (`1,051 B`, FDE `#83054` / `0xeccd7c`, CIE `0xca6ed8`, `NO-LSDA`).

## Identity & Scope

- **Target:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Extent:** `0x45295b0..0x45299cb` (`1,051 B`, file offset `0x45285b0`, body `sha256: cd438140a007425cf0dba8aa68c1897f706bb2fe1a787735e04f653439b21c79`)
- **Callers:** `0` direct calls; `3` indirect GOT calls through RELA slot `0x64e8bd0`:
  - `0x2f146a1` inside FDE `#43498` (`0x2f144c0..0x2f14756`, spot dust conversion calling variant `7` with `""`)
  - `0x545f4fd` inside FDE `#106449` (`0x545eaf0..0x545fa29`, fill direction formatter)
  - `0x54603d7` inside FDE `#106450` (`0x545fa30..0x5460922`, sibling fill emitter that also calls `0x44889f0` `closed_pnl_and_dir`)
- **Semantic Role:** First-party `l1` `TradeDirOverride::to_dir_string(self, default_dir: &str) -> String`:
  - Dispatches `11` variants via jump table `0x7d3728` (scalar-pair ABI `sil` discriminant + `dl` payload, `rcx`/`r8` fallback `&str`, `rdi` sret `String`):
    - `0` (`Na`) and `6` (`FallbackVariant6`, exact symbolic variant name not serialized in this function): clone `default_dir` (`default_dir.to_string()`).
    - `1` (`LiquidatedCross(Side)`): `format!("Liquidated Cross {}", if side == Side::Bid { "Long" } else { "Short" })`.
    - `2` (`LiquidatedIsolated(Side)`): `format!("Liquidated Isolated {}", if side == Side::Bid { "Long" } else { "Short" })`.
    - `3` (`Settlement`): `"Settlement"`.
    - `4` (`AutoDeleveraging`): `"Auto-Deleveraging"`.
    - `5` (`NetChildVaultPositions`): `"Net Child Vaults"`.
    - `7` (`SpotDustConversion`): `"Spot Dust Conversion"`.
    - `8` (`BoleBackstopLiquidation`): `"Backstop Borrow Liquidation"`.
    - `9` (`BolePartialLiquidation`): `"Partial Borrow Liquidation"`.
    - `10` (`OutcomeUserAction(OutcomeUserAction)`): dispatches `4` sub-variants via jump table `0x7d3754` (`"Split Outcome"`, `"Merge Outcome"`, `"Negate Outcome"`, `"Merge Question"`).
- **Cleanliness:** `0` external crates, `0` vendored crates, `0` registry sources in `Cargo.lock`, `0` non-standard `-C llvm-args`, `#![forbid(unsafe_code)]` on both workspace crates (`l1`, `trade_dir_override_45295b0`).

## Verification Metrics

- **Extent:** `1,051 / 1,051 B` exact
- **Non-relocation equality:** `891 / 891 B` (`100.00%`), `relocation_qualified = true`, `non_relocation_difference_offsets = []` (`raw_equal = 893 / 1,051 B`)
- **Relocations:** `40 / 40` exact (`16` `R_X86_64_PC32` + `24` `R_X86_64_GOTPCREL`: `malloc`/`_rjem_malloc`, `memcpy`, `alloc::raw_vec::handle_error`, `alloc::fmt::format::format_inner`)
- **`.rodata` & Jump Tables:** `11 / 11` `.rodata` string/format payloads and both jump tables (`11`-entry outer + `4`-entry `OutcomeUserAction`) byte-verified
- **Unwind:** exact `26`-op CFA unwind program (`0x3c B` FDE, `cfa=rsp+80`), `NO-LSDA` on both target and compiled object
- **Negative controls:** `10 / 10` rejected live, `8 / 8` rejected offline

## Commands

```bash
python3 research/work-items/RE-001-node115-trade-dir-override-45295b0/verify.py --check --controls
python3 research/work-items/RE-001-node115-trade-dir-override-45295b0/verify.py --rebuild --controls
python3 -m unittest tests/test_trade_dir_override_45295b0_115.py
cargo test --offline --locked --manifest-path research/work-items/RE-001-node115-trade-dir-override-45295b0/harness/Cargo.toml
(cd research/work-items/RE-001-node115-trade-dir-override-45295b0 && sha256sum -c MANIFEST.sha256)
```
