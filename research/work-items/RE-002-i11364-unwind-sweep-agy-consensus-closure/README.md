# RE-002 #11364 / RE-008 #3926: compiled unwind sweep for component `consensus` (203 records)

- Target: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Component: `consensus` (auto-imported by `tools/unwind_registry.py` via `RE-002-i11364-unwind-sweep-*/results.tsv`; zero shared JSON edits).
- Result: **203/203 compiled `rustc 1.95.0` unwind records (`175 equal`, `28 padding`, `0` non-equal; `14,532 FDE B`, `153 LSDAs / 8,069 LSDA B`)** freshly cross-compiled offline across `120` distinct upstream packets (with exact `same_code` match on every function body; zero byte transplantation):
  - **First-party `consensus` (`fp`)**: **162 records** (`140 equal`, `22 padding`)
  - **`consensus`-tagged dependencies (`dep`)**: **41/41 records** (`35 equal`, `6 padding`) — closes `consensus` dependency unwinds to 100.00%.
  - **Known remaining gap (documented honestly)**: `0x4fbbdc0` (`RE-008-node115-consensus-identity-batch-4`, `393 B`) requires Linux `libLLVM.so` (`batch-4/forward.py`) and is left open for a Linux-hosted follow-up.

## Verification
```bash
python3 -B research/work-items/RE-002-i11364-unwind-sweep-agy-consensus-closure/verify.py --self-test
(cd research/work-items/RE-002-i11364-unwind-sweep-agy-consensus-closure && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_agy_consensus_unwind_closure_115.py -v
```
