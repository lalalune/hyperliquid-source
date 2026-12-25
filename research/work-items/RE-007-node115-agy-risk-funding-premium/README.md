# RE-007 node #115: clean-room Rust reconstruction of `risk` `FundingTracker::funding_premium` (`0x44d9060`, `1,188 B`)

- **Target:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `risk` (net-new open first-party FDE from `RE-007-node115-risk-mapped-inventory/inventory.tsv`)
- **Window:** `0x44d9060..0x44d9504` (`1,188 B`)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, Linux x86-64, `#![forbid(unsafe_code)]`, zero `crates.io` registry dependencies (`Cargo.lock` uses vendored in-repo path deps only).

## Verification

- **Compiled object (`rebuilt.bin`):** `1,188/1,188 B`, `0` non-relocation byte diffs across all `1,044` non-relocation bytes, `36` ELF relocations (`144 B`) audited by opcode and target ELF section.
- **Placed bytes (`placed.bin`):** `1,188/1,188 B` raw-equal to node #115 `.text` at `0x44d9060..0x44d9504` (only the 36 audited 4-byte relocation operands placed; `0` non-relocation bytes modified).
- **Unwind parity:** `tools/unwind_compare_115.py` reports `result equal` (`range`, `cfa`, `cie`, `personality`, `lsda`, `types` all `equal`).
- **Determinism & controls:** `python3 -B research/work-items/RE-007-node115-agy-risk-funding-premium/verify.py --rebuild --self-test` verifies two clean empty-`CARGO_HOME` offline builds match byte-for-byte, rejects a source-mutation control (`/= 100.0` -> `*= 100.0`), and rejects all `7/7` static corruption controls.
