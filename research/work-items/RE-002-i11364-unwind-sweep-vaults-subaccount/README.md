# RE-002 #11364 / #3925 · Vaults unwind: SubAccountTracker lookups (partial)

- **Component**: `vaults` (issue 3925); unwind records are tracked across components in issue 11364.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, the two-step recipe of
  [RE-001-i3925-sub-account-lookup-relocations](../RE-001-i3925-sub-account-lookup-relocations/README.md) (`rebuild.py --recompile`).
- **Claim**: **partial**. 2 vaults windows that had no imported unwind verdict (`prior.tsv` lists them with result `-`) now have a machine-checked `equal` row:
  108 FDE bytes, no LSDA. No byte window, owner or gate changes.
- **Static only**: the #115 binary is parsed and never executed. The compiled object is never linked or run.

## Prior work

[RE-001-i11364-w29-vaults-subaccount-unwind](../RE-001-i11364-w29-vaults-subaccount-unwind/README.md) already
reported both FDEs as normalized-equal (raw 7 differing relocation/back-reference bytes each) on 2026-12-17. Its
result is not in a form `tools/unwind_registry.py` imports, so the registry kept both open. This packet adds no new
finding beyond that one; it supplies the importable `results.tsv` row and an offline re-check.

## Question

`SubAccountTracker::master_lookup` `0x366af60..0x366b035` (213 B) and `SubAccountTracker::is_sub_account`
`0x366b040..0x366b0c6` (134 B) are raw-equal vaults windows owned by RE-001-i3925-sub-account-lookup-relocations,
which keeps no source. The [vaults unwind sweep](../RE-002-i11364-unwind-sweep-vaults/README.md) compiles only the owning
packet, so both stayed open. Their source is the rebuild in
[RE-007-node115-risk-exchange-vaults-logic-byte-matches](../RE-007-node115-risk-exchange-vaults-logic-byte-matches/README.md)
(`stubs.rs` rlib + `main.rs` object). Does that object reproduce the two #115 `.eh_frame` records?

## Method

`verify.py --build` compiles `stubs.rs` and `main.rs` with the recipe above, then binds every compiled function to #115
windows with `Ledger.add_objects` of [RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md)
(a compiled body binds only when it equals the window outside relocation fields). For the two vaults windows it records the
bound symbol and the compiled record (range, CFA program, CIE, personality, LSDA, type table) in `records.jsonl`.
Without options `verify.py` rechecks offline that each stored compiled record has the row's digest, that
`unwind.cause(compiled, #115 record)` is the stated verdict, and that both windows are registered vaults FDE windows.

## Result (`results.tsv`, `records.jsonl`, `summary.json`, `offline.log`)

| Window | Symbol | FDE bytes | LSDA | Verdict |
| --- | --- | ---: | --- | --- |
| `0x366af60` | `main::vault_master_lookup_213` | 64 | none | `equal` |
| `0x366b040` | `main::vault_is_sub_account_134` | 44 | none | `equal` |

`tools/unwind_registry.py` imports `results.tsv` through its `RE-002-i11364-unwind-sweep-*/results.tsv` glob
(last lines of `offline.log`). The same object also binds 42 non-vaults windows (std `Once` closures, risk-check helpers);
they are not reported or credited here.

Negative controls (all rejected, `offline.log`): altered row digest, one flipped CFA program byte in a compiled record,
compiled range off by one, row moved to a neighbouring start, a row dropped, a duplicated row.

## Observations, inferences, unknowns

- Observation: both compiled records equal the #115 records in every compared field; neither function has an LSDA.
- Inference: none beyond the binding rule; the two bodies were already raw-equal windows.
- Unknown: whole-section `.eh_frame` placement; only records are compared.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-unwind-sweep-vaults-subaccount
python3 -B $P/verify.py
python3 -B $P/verify.py --build
python3 tools/run_tests.py --only tests/test_unwind_sweep_vaults_subaccount_3925_115.py
```

The first command needs no compiler; the second needs `rustc +1.95.0`.
