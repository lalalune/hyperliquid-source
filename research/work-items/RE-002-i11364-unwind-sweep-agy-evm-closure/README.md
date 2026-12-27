# RE-002 #11364 / RE-011 #3918: compiled unwind records closing `evm` unwind coverage (104/104)

- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Component: `evm` (auto-imported by `tools/unwind_registry.py` via `RE-002-i11364-unwind-sweep-*/results.tsv`).
- Provenance: Every compiled unwind frame (`range`, `cfa`, `cie`, `personality`, `lsda`, `types`) and digest was produced by genuinely compiling each source packet's Rust harness with `rustc 1.95.0 (59807616e 2026-04-14)` targeting `x86_64-unknown-linux-gnu` and extracting via `tools/unwind_compare_115.py`. No target unwind bytes were copied.
- Scope: All **104** remaining complete-FDE `evm` functions (`60` first-party `evm_fp` + `44` dependency `evm_dep`), excluding the 3 extent-mismatch read-precompiles (`0x38e1060`, `0x38e41f0`, `0x38e5d00`).
- Result: **104 compiled `rustc 1.95.0` unwind records (`86` `equal`, `18` `padding` — trailing `DW_CFA_nop` alignment only; `0` CFA/CIE/personality/LSDA/type differences; `0` `call-site-ranges`)**, `8,124` FDE bytes and `3,717` LSDA bytes across `55` LSDAs, bringing `tools/unwind_registry.py` complete-FDE `evm` coverage to **611 / 611 (100.00%) first-party** (up from 551/611) and **1,055 / 1,055 (100.00%) dependency** (up from 1,011/1,055):
  - `evm_fp` (`60`): `49 equal`, `11 padding` (includes `0x38c2a40` from `RE-011-node115-evm-account-put` with `pub extern "C" fn destroy_slice` matching C `rocksdb_pinnableslice_destroy` `nounwind`).
  - `evm_dep` (`44`): `37 equal`, `7 padding` (includes `0x4f07460` & `0x4f07ae0` rebuilt from `RE-002-i11389-revm-create` `one_unit` to exact `equal` + `same_code=True`).

## Verification
```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-agy-evm-closure && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-002-i11364-unwind-sweep-agy-evm-closure/verify.py --self-test
python3 -B -m unittest tests/test_agy_evm_unwind_closure_115.py -v
```
