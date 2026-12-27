# RE-002 #11364 / RE-004 #3908: compiled unwind records closing `assets` unwind coverage (117/117)

- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Component: `assets` (auto-imported by `tools/unwind_registry.py` via `RE-002-i11364-unwind-sweep-*/results.tsv`).
- Result: **117 compiled `rustc 1.95.0` (`x86_64-unknown-linux-gnu`) unwind records (`97` `equal`, `20` `padding` — trailing `DW_CFA_nop` alignment only; `0` CFA/CIE/personality/LSDA/type differences; `8,796` FDE B, `65` LSDAs / `3,601` LSDA B)** covering all **117** missing raw-equal `assets` functions (`95` first-party excluding extent-mismatch `0x55c86c0`: `80` `equal` + `15` `padding`; `22` dependency: `17` `equal` + `5` `padding`), with `0` overlap against prior ledgers.
- Live coverage: brings `tools/unwind_registry.py` coverage across all **1,031 / 1,031 (100.00%)** registered raw-equal first-party `assets` windows (only extent-mismatch `0x55c86c0` tracked separately) and all **62 / 62 (100.00%)** registered `assets` dependency windows to `equal`/`padding` (`0` missing, `0` non-equal).
- Provenance (zero byte transplantation, zero tracked packets modified):
  - **114 records** freshly cross-compiled offline with `rustc 1.95.0 (59807616e 2026-04-14)` targeting `x86_64-unknown-linux-gnu` from staged copies of their original upstream Rust harnesses across 72 existing packets under `research/work-items/` and parsed from compiled ELF relocatable objects via `tools/unwind_compare_115.py` with `same_code` + `relaxed` = `True`. Notably:
    - `0x2f05140` (`RE-012-i3921-annotation-brief-2f05140`): destructuring `let Self { category, display_name, keywords, .. } = self;` in the staged copy preserved all 339 code bytes and aligned the `EH_LABEL` 4 bytes earlier (`+174` -> `+170`), settling the LSDA call-site table to byte-exact `equal`.
    - `0x3c43300` (`RE-004-node115-stream-e1-fees-book-logic-wave3-byte-matches`): removing the synthetic panic branch from the staged `F30::drop` placeholder preserved all 308 code bytes and matched the `nounwind` second-drop call-site span (`278..286`, `286..308`), settling the LSDA to byte-exact `equal`.
  - **3 records** (`0x3eeca10`, `0x3eecd90`, `0x3eeedf0` from `RE-002-i3929-elf-price-access`, `69 B` each, no LSDA) parsed directly from MANIFEST-verified `rustc 1.95.0` compiled FDE blobs in `RE-002-i11364-verify-unwind-data-windows/fde.bin` (`3/3 equal`).

## Verification
```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-agy-assets-closure && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-002-i11364-unwind-sweep-agy-assets-closure/verify.py --self-test
python3 -B -m unittest tests/test_agy_assets_unwind_closure_115.py -v
```
