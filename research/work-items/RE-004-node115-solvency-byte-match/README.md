# RE-004-node115-solvency-byte-match

Clean-room Rust (`rustc 1.95.0`, edition 2024, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `panic = "abort"`, `codegen-units = 16`, 0 external dependencies) exact FDE byte-match for Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

- **Window:** `node115-fees-net-fee-solvency-36a58d0`
- **FDE Range:** `0x36a58d0..0x36a5d40` (**1,136 / 1,136 B**, **0 extent mismatch**, **0 non-relocation diffs**, **34/34** relocations verified against `#115` `.rodata` f64 constants `[1.0, 5e-6, 0.2, 6.0, 0.1, 2.0, 40.0]`, `[f64; 6]` at `0x79d4d0`, `fma`, `sdallocx`, `LazyLock`, `Once::call`, and rayon second-pass driver `0x457cbf0`).
- **Verification:** `python3 research/work-items/RE-004-node115-solvency-byte-match/verify.py` performs 2x deterministic offline builds with an empty `CARGO_HOME`, verifies `.eh_frame` FDE bounds and all 34 target relocation bindings, and checks all 1,000/1,000 non-relocation one-bit corruption controls.
