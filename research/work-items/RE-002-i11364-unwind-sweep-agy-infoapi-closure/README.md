# RE-002 #11364 / RE-015 #3921: compiled unwind records closing `info-api` unwind coverage (167/167 raw-equal)

- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Component: `info-api` (auto-imported by `tools/unwind_registry.py` via `RE-002-i11364-unwind-sweep-*/results.tsv`).
- Result: **167 compiled `rustc 1.95.0` (`x86_64-unknown-linux-gnu`) unwind records (`154` `equal`, `13` `padding` — trailing `DW_CFA_nop` alignment only; `0` CFA/CIE/personality/LSDA/type differences; `12,372` FDE B, `143` LSDAs / `7,252` LSDA B)** covering:
  - **129 / 129** remaining raw-equal first-party `info-api` functions (`118 equal`, `11 padding`; excludes only extent-mismatch `0x2c7fd80`, which is being rebuilt separately).
  - **38 / 38** remaining `info-api`-tagged dependency functions (`36 equal`, `2 padding`).
- Provenance: 100% freshly compiled offline with `rustc 1.95.0` (`x86_64-unknown-linux-gnu`) across 68 existing upstream Rust harnesses under `research/work-items/` (parsed from compiled ELF `.eh_frame`/`.gcc_except_table` via `tools/unwind_compare_115.py` with `same_code` + `relaxed` = `True`; zero target byte/FDE copying). Note: for `0x2f04f70` (`RE-012-i3921-perp-annotation-info-2f04f70`), destructuring `let Self { category, description, display_name, keywords, updated_at: _ } = self;` preserves all 464 code bytes and shifts the `Vec<String>::clone` `EH_LABEL` 4 bytes earlier to `+228`, settling its LSDA call-site table to byte-exact `equal`.
- Live `tools/unwind_registry.py` coverage across registered `info-api` windows after auto-import: **663 / 664** first-party (`649 equal`, `14 padding`; **663 / 663 = 100.00%** of raw-equal first-party windows; only extent-mismatch `0x2c7fd80` open) and **61 / 61 (100.00%)** `info-api`-tagged dependency functions (`58 equal`, `3 padding`).

## Verification
```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-agy-infoapi-closure && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-002-i11364-unwind-sweep-agy-infoapi-closure/verify.py --check
python3 -B research/work-items/RE-002-i11364-unwind-sweep-agy-infoapi-closure/verify.py --self-test
python3 -B -m unittest tests/test_agy_infoapi_unwind_closure_115.py -v
```
