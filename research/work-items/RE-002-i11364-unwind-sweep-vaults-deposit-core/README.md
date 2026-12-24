# RE-002 #11364 / #3925 · Vaults unwind: deposit core 0x44ae810 (partial)

- **Component**: `vaults` (issue 3925); unwind records are tracked across components in issue 11364.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, the Cargo harness of
  [RE-001-i3925-vaults-deposit-core-match](../RE-001-i3925-vaults-deposit-core-match/README.md)
  (`--release --offline --locked`, `CARGO_INCREMENTAL=0`, `RUSTFLAGS=-Csave-temps`, as its `rebuild.sh`).
- **Claim**: **partial**. The vaults window `0x44ae810..0x44af2e1` (2769 B), which no committed ledger gave an unwind
  verdict, now has a machine-checked `padding` row: the compiled `.eh_frame` record equals the #115 record in range,
  CIE, personality and LSDA (21 B), and its CFA program equals #115 once trailing `DW_CFA_nop` bytes are trimmed.
  It is **not** `equal`. No byte window, owner or gate changes.
- **Static only**: the #115 binary is parsed and never executed. The harness binary is never run.

## Question

RE-001-i3925-vaults-deposit-core-match (vaults-lead, 2026-12-23) reproduces the deposit core body outside relocation
fields, but the vaults unwind sweep ran before it landed, so the window had no unwind verdict
(`tools/unwind_registry.py` import gave none). Does the same build reproduce the #115 FDE and LSDA?

## Method

`verify.py --build` builds the owning packet's harness into a temporary directory and passes the five post-ThinLTO
objects of its `p01wg_eq` crate (`p01wg_bin-*.p01wg_eq-*.rcgu.o.rcgu.o`) to `Ledger.add_objects` of
[RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md). A compiled body binds only when it
equals the #115 window outside relocation fields. For `0x44ae810` it stores the bound symbol and the compiled record
(range, CFA program, CIE, personality, LSDA, type table) in `records.jsonl`. Without options `verify.py` rechecks
offline that the stored record has the row's digest, that `unwind.cause(compiled, #115 record)` is the stated verdict
and that the window is a registered vaults FDE window, then runs six negative controls. `detail.py` prints the
field-by-field comparison and the registry import.

## Result (`results.tsv`, `records.jsonl`, `summary.json`, `offline.log`)

| Window | Symbol | FDE bytes | LSDA bytes | Verdict |
| --- | --- | ---: | ---: | --- |
| `0x44ae810` | `p01wg_eq::deposit` | 84 | 21 | `padding` |

- CFA program: #115 68 B, compiled 72 B; the compiled one has 4 more trailing zero (`DW_CFA_nop`) bytes, all other bytes equal.
- `tools/unwind_registry.py` imports `results.tsv` through its `RE-002-i11364-unwind-sweep-*/results.tsv` glob
  (last line of `offline.log`: `padding`).
- The same objects bind 8 more #115 windows (`bound 9` in the BUILD line); they are not reported or credited here
  (the withdraw gate `0x44ab4a0` control already has an `equal` verdict from the vaults sweep).
- Negative controls (all rejected, `offline.log`): altered row digest, one flipped CFA program byte, compiled range off by
  one, row moved to a neighbouring start, row dropped, duplicated row.
- Rebuilds gave byte-identical `results.tsv`, `records.jsonl` and `summary.json`.

## Observations, inferences, unknowns

- Observation: the compiled record differs from #115 only in trailing CFA padding (4 bytes).
- Inference: the padding length depends on where the FDE sits in its object's `.eh_frame` (compare.py's padding rule),
  i.e. on the harness's codegen-unit layout, not on the function's code. Not tested by changing the layout.
- Unknown: whole-section `.eh_frame` placement; only records are compared.
- Note for sweep users: `RE-002-i11364-unwind-sweep-vaults/verify.py` excludes prior verdicts whose evidence path starts
  with its own directory name, which also drops this packet's and the `-subaccount` packet's rows; its `--open` list
  therefore still shows those windows. The registry import itself is not affected.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-unwind-sweep-vaults-deposit-core
python3 -B $P/verify.py
python3 -B $P/detail.py
python3 -B $P/verify.py --build
python3 tools/run_tests.py --only tests/test_unwind_sweep_vaults_deposit_core_3925_115.py
```

The first two commands need no compiler; the third needs `rustc +1.95.0` and the vendored crates (about a minute).
