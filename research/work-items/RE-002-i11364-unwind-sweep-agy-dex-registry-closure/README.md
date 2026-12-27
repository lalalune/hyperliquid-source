# RE-002 #11364 / RE-007 #3920: compiled unwind records closing `dex-registry` unwind coverage (88/88)

- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Component: `dex-registry` (auto-imported by `tools/unwind_registry.py` via `RE-002-i11364-unwind-sweep-*/results.tsv`).
- Result: **88 compiled `rustc 1.95.0` unwind records (`80` `equal`, `8` `padding` — trailing `DW_CFA_nop` alignment only; `0` CFA/CIE/personality/LSDA/type differences; `6,892` FDE B, `62` LSDAs / `5,876` LSDA B)** covering all remaining `73` registered first-party `dex-registry` functions (excluding `0x2703230` and open `0x4469de0`, reconstructed separately) and all `15` remaining `dex-registry`-tagged dependency functions:
  - First-party (`73`): `68` `equal`, `5` `padding` (`48` parsed directly from committed compiled `rustc 1.95.0` ELF records in `RE-007-i3920-unwind-completion/objects.jsonl` [48/48 `equal`]; `25` freshly compiled with `rustc 1.95.0 --target x86_64-unknown-linux-gnu` from their original Rust work-item harnesses in `work/agy-dex-registry/unwind-closure/` and parsed via `tools/unwind_compare_115.py` with `same_code` + `relaxed` = `True`, including `0x2beecd0` from twin `0x54cae80`'s `RE-009-i3923-abci-dec24-vote-step` harness and `0x558cc90`/`0x5590380` with may-unwind `inner_action` in `RE-007-i3920-dex-registry-abstraction-wave3`).
  - Dependency (`15`): `12` `equal`, `3` `padding` (all `15` freshly compiled with `rustc 1.95.0 --target x86_64-unknown-linux-gnu` from their original Rust work-item harnesses and parsed via `tools/unwind_compare_115.py` with `same_code` + `relaxed` = `True`).
- Brings `tools/unwind_registry.py` coverage across registered `dex-registry` windows to **620 / 621** first-party (excluding `0x2703230`) and **147 / 147 (100.00%)** dependency functions. Zero byte transplantation; zero tracked repository packets modified.

## Verification
```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-agy-dex-registry-closure && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-002-i11364-unwind-sweep-agy-dex-registry-closure/verify.py --self-test
python3 -B -m unittest tests/test_agy_dex_registry_unwind_closure_115.py -v
```
