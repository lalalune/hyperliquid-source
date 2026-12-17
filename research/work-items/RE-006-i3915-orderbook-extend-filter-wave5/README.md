# RE-006-i3915-orderbook-extend-filter-wave5

- **Component / Issue**: `orderbook` / `#3915`
- **Target**: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Scope**: 4 exact `.text` FDEs (`+1,646 B`), **4/4 = 100.00% raw-equal** (`0` non-relocation diffs, `0` remaining relocations — all 8 call targets resolved cleanly from already-registered non-`orderbook` `foundation` windows in `research/byte-windows/`):
  - `0x233c7d0` (`411 B`): `Vec<u64>::extend_desugared` over filtered `SmallMapIter<u64, Order104>` CGU 1 (`0x238ffe0` + `0x231e050`)
  - `0x5b6dab0` (`411 B`): `Vec<u64>::extend_desugared` over filtered `SmallMapIter<u64, Order104>` CGU 2 (`0x5137810` + `0x5963a10`)
  - `0x233c2d0` (`412 B`): `Vec<u64>::extend_desugared` over filtered `SmallMapIter<u64, Order88>` CGU 1 (`0x2385d50` + `0x231e050`)
  - `0x5b6d750` (`412 B`): `Vec<u64>::extend_desugared` over filtered `SmallMapIter<u64, Order88>` CGU 2 (`0x5139a50` + `0x5963a10`)
- **Clean-room build**: `#![forbid(unsafe_code)]`, `rustc +1.95.0`, `opt-level = 3, lto = "thin", codegen-units = 16`, zero external dependencies, offline `--locked`, verified bit-identical under `--double-build`.
