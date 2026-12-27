# RE-002 #11364 / RE-008 #3928: compiled unwind records closing `staking` unwind coverage (3/3 `equal`)

- Target: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Component: `staking` (auto-imported by `tools/unwind_registry.py` via `RE-002-i11364-unwind-sweep-*/results.tsv`).
- Result: **3 compiled `rustc 1.95.0` unwind records (`3` `equal`, `0` `padding`; `224` FDE B, `225` LSDA B)** covering all remaining `2` counted first-party `staking` functions (`0x25d9810` `StakingLink::serialize`, `0x3c322c0` `Proposal::serialize` — compiled from `RE-008-node115-agy-staking-batch1/harness`) and `1` `staking`-tagged dependency function (`0x1f9ad20` `L1VoteStakes` StrRead JSON reader — from `RE-002-node115-serde-l1-vote-stakes`), bringing `tools/unwind_registry.py` coverage to **726 / 726 (100.00%) counted `staking` functions** (`698 equal` + `28 padding`) and **53 / 53 (100.00%) `staking`-tagged dependency functions** (`47 equal` + `6 padding`).

## Verification
```bash
python3 -B research/work-items/RE-002-i11364-unwind-sweep-agy-staking-closure/verify.py --self-test
(cd research/work-items/RE-002-i11364-unwind-sweep-agy-staking-closure && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_agy_staking_unwind_closure_115.py -v
```
