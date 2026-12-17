# RE-010-i3919-exchange-dedup-s22-wave5

- **Component / Issue**: `exchange` / `#3919`
- **Target**: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Scope**: 4 exact `.text` FDEs (`+1,115 B`), **4/4 = 100.00% pure-ELF raw-equal** (`0` non-relocation diffs, `0` remaining relocations):
  - `0x2319fe0` (`384 B`): `Vec<(u64, Val32)>::dedup_by` (CGU 1, 2× `_rjem_sdallocx@got`)
  - `0x5b2e5b0` (`384 B`): `Vec<(u64, Val32)>::dedup_by` (CGU 2, 2× `_rjem_sdallocx@got`)
  - `0x5b48af0` (`189 B`): `<Vec<S22> as Clone>::clone` (`cgu = 16`, 2× `handle_error@got`, 1× `_rjem_malloc@got`)
  - `0x2321e30` (`158 B`): `<Vec<S22> as Clone>::clone` (`cgu = 1`, 1× `_rjem_malloc@got`, 1× `handle_error@got`)
- **Clean-room build**: `#![forbid(unsafe_code)]`, `rustc +1.95.0`, `opt-level = 3, lto = "thin"` (`cgu = 16` + `cgu = 1`), offline `--locked`, verified bit-identical under `--double-build`.
