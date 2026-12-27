# RE-002 #11364 / RE-010 #3924: compiled unwind records closing `action-dispatch` unwind coverage (99/99)

- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Component: `action-dispatch` (auto-imported by `tools/unwind_registry.py` via `RE-002-i11364-unwind-sweep-*/results.tsv`).
- Result: **99 compiled `rustc 1.95.0` (`x86_64-unknown-linux-gnu`) unwind records (`86` `equal`, `13` `padding` — trailing `DW_CFA_nop` alignment only; `0` CFA/CIE/personality/LSDA/type differences; `8,092` FDE B, `81` LSDAs / `3,119` LSDA B)** covering all 99 missing/non-equal first-party `action-dispatch` functions (excluding `0x4210fa0`, tracked separately in the pending-guard rebuild), bringing live `tools/unwind_registry.py` coverage on all 99 targets to **99 / 99 (100.00%) `equal`/`padding`** (731 / 731 registered raw-equal first-party `action-dispatch` windows + 78 / 78 dependency windows).
- Router upgrades: supersedes all 6 previously non-equal `RE-010-node115-action-dispatch-unwind-ledger/objects.tsv` router entries via `tools/unwind_registry.py` rank merge:
  - `0x2bda7c0` (`call-site-ranges` -> `padding`, `RE-010-node115-dispatch-unwind`)
  - `0x2bdbaa0` (`call-site-ranges` -> `equal`, `RE-010-node115-dispatch-unwind`)
  - `0x54a2f90` (`cfa-and-table` -> `equal`, `RE-010-node115-router-cleanup-ranges`)
  - `0x54a3a00` (`cfa-and-table` -> `equal`, `RE-010-node115-router-cleanup-ranges`)
  - `0x55f99b0` (`call-site-ranges` -> `equal`, `RE-010-node115-dispatch-unwind`)
  - `0x55faa80` (`call-site-ranges` -> `equal`, `RE-010-node115-router-cleanup-ranges`)
- Provenance: 82 records from five MANIFEST-verified compiled `rustc 1.95.0` unwind packets (`RE-010-node115-dispatch-unwind`: 52, `RE-010-node115-dispatch-handler-frames`: 15, `RE-010-node115-wrapper-unwind`: 11, `RE-010-node115-router-cleanup-ranges`: 3, `RE-010-node115-recording-endpoints`: 1) and 17 records freshly cross-compiled from their original Rust packet sources with `rustc 1.95.0 (59807616e 2026-04-14)` targeting `x86_64-unknown-linux-gnu` (`RE-010-i3924-action-dispatch-wave1`: 6, `RE-010-node115-gov-propose-handlers`: 2, plus 1 each from `RE-010-i3924-action-dispatch-wave2`, `RE-010-node115-l1map-fold-entry-3bee3a0`, `RE-010-node115-spot-deploy-handlers`, `RE-010-i3924-claim-rewards-central-w1`, `RE-010-i3924-outcome-deployer-central-w1`, `RE-010-node115-deposit-credit-direct`, `RE-001-node115-l1map-rate-payload`, `RE-010-node115-create-sub-account`, and `RE-005-i3912-asset-neighbors`). Every record was extracted from compiled ELF relocatable objects via `tools/unwind_compare_115.py` with body+relocation match verified; zero target `.eh_frame`/`.gcc_except_table` bytes were copied.

## Verification
```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-agy-action-dispatch-closure && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-002-i11364-unwind-sweep-agy-action-dispatch-closure/verify.py --self-test
python3 -B -m unittest tests/test_agy_action_dispatch_unwind_closure_115.py -v
```
