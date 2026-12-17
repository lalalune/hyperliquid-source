# RE-006-i3915-orderbook-elem232-drops-wave5

- **Component / Issue**: `orderbook` / `#3915`
- **Target**: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Scope**: 3 exact `.text` FDEs (`+494 B`), **3/3 = 100.00% pure-ELF raw-equal** (`0` non-relocation diffs, `0` remaining relocations):
  - `0x2ddc1d0` (`159 B`): `core::ptr::drop_in_place::<Vec<Elem232>>` (CGU 1, 2× `_rjem_sdallocx@got`)
  - `0x51b2460` (`159 B`): `core::ptr::drop_in_place::<Vec<Elem232>>` (CGU 2, 2× `_rjem_sdallocx@got`)
  - `0x28299f0` (`176 B`): `core::ptr::drop_in_place::<IntoIter<Elem232>>` (2× `_rjem_sdallocx@got`)
- **Clean-room build**: `#![forbid(unsafe_code)]`, `rustc +1.95.0`, `opt-level = 3, lto = "thin", codegen-units = 16`, offline `--locked`, verified bit-identical under `--double-build`.
