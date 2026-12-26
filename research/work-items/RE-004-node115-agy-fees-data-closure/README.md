# RE-004 #3913 node #115: closing the final 26 compiled data objects read by `fees`

- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Component: `fees`.
- Scope: registers **26 compiled `rustc 1.95.0` data objects (`1,159 B`, `0` overlaps)** covering all **29** previously uncovered data references across the 488 counted `fees` functions (`RE-004-node115-fees-binary-inventory/fees.tsv`), bringing `fees` data-reference coverage to **1,018 / 1,018 (100.00%)**.

## Contents
- `15` `.rodata` serde field-name string literals (`257 B`, raw-equal to compiled `.o` input sections)
- `7` `.rodata` switch jump tables (`806 B`, covering 10 single/dual references; every 4-byte block-offset entry verified against compiled CFG offsets)
- `4` `.data.rel.ro` serde descriptor/slice structs (`96 B`, 4 `R_X86_64_RELATIVE` slots audited against `.rela.dyn`, zero non-reloc byte diffs)
- Source packets compiled offline with `rustc 1.95.0`: `RE-005-i3912-vote-fee-json`, `RE-004-fees-optional-state`, `RE-004-fees-tracker-json-reader`, `RE-004-fees-user-json`, `RE-004-fees-tracker-readers`.
- Registered in `research/data-windows/agy-fees-closure-data.json` and pinned in `research/data-windows.json`.

## Verification
```bash
python3 -B research/work-items/RE-004-node115-agy-fees-data-closure/verify.py --self-test
```
