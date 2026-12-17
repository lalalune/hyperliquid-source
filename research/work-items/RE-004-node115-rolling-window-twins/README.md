# RE-004-node115-rolling-window-twins

Clean-room Rust (`rustc 1.95.0`, edition 2024, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `panic = "abort"`, `codegen-units = 16`, vendored `chrono-0.4.38` + `num-traits-0.2.19` + `autocfg`, **0 `crates.io` registry entries**) exact FDE byte-matches for Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

- `node115-fees-rolling-perp-vlm-5b012a0`: `0x5b012a0..0x5b01591` (**753 / 753 B**, 11/11 relocations verified, 0 non-reloc diffs)
- `node115-fees-rolling-spot-vlm-5b015a0`: `0x5b015a0..0x5b01891` (**753 / 753 B**, 11/11 relocations verified, 0 non-reloc diffs)
- **Total:** **2 whole FDEs / 1,506 B**, **0 extent mismatches**, **0 non-reloc diffs**, **1,418/1,418** non-relocation one-bit corruption controls rejected across 2x deterministic offline builds with empty `CARGO_HOME`.
