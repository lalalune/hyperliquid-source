# RE-002 #11364 / RE-004 #3913: compiled unwind records closing `fees` unwind coverage (44/44)

- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Component: `fees` (auto-imported by `tools/unwind_registry.py` via `RE-002-i11364-unwind-sweep-*/results.tsv`).
- Result: **44 compiled `rustc 1.95.0` unwind records (`38` `equal`, `6` `padding` — trailing `DW_CFA_nop` alignment only; `0` CFA/CIE/personality/LSDA/type differences)** covering all remaining `23` counted `fees.tsv` functions and `21` `fees`-tagged dependency functions, bringing `tools/unwind_registry.py` coverage to **488 / 488 (100.00%) counted `fees` functions** and **84 / 84 (100.00%) `fees`-tagged dependency functions**.

## Verification
```bash
python3 -B research/work-items/RE-002-i11364-unwind-sweep-agy-fees-closure/verify.py --self-test
```
