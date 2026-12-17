# RE-007-i3916-risk-pair632-drops-wave5

- **Component / Issue**: `risk` / `#3916`
- **Target**: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Scope**: 2 exact `.text` FDEs (`+451 B`), **2/2 = 100.00% pure-ELF raw-equal** (`0` non-relocation diffs, `0` remaining relocations):
  - `0x59cf230` (`266 B`): `core::ptr::drop_in_place::<IntoIter<RiskPair632>>` (2× `_rjem_sdallocx@got`)
  - `0x2775be0` (`185 B`): `core::ptr::drop_in_place::<RiskPair632>` (4× `_rjem_sdallocx@got`)
- **Clean-room build**: `#![forbid(unsafe_code)]`, `rustc +1.95.0`, `opt-level = 3, lto = "thin"` (`cgu = 1` + `cgu = 16`), offline `--locked`, verified bit-identical under `--double-build`.
