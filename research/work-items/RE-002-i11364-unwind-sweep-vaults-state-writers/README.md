# RE-002 #11364 / #3925 · Vaults unwind: nine rmp writer windows from the state-sequence-writers build (partial)

- **Component**: `vaults` (issue 3925); unwind records are tracked across components in issue 11364.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `build.sh` of
  [RE-002-node115-state-sequence-writers](../RE-002-node115-state-sequence-writers/README.md) in its recorded
  configurations `state 16`, `agents 12` and `records 10` (ThinLTO, `-C save-temps`, rmp-serde 1.3.0 from the cargo registry with
  that packet's one `#[inline(always)]` change).
- **Claim**: **partial**. Nine vaults windows that no committed ledger gave an unwind verdict now have a machine-checked
  `equal` row (652 FDE bytes, 330 LSDA bytes). No byte window, owner or gate changes.
- **Static only**: the #115 binary is parsed and never executed. Compiled objects are never linked or run.

## Question

The windows below are registered to vaults. Their owners either keep no compilable source (the two RE-010 packets) or
build through a script the unwind sweeps do not run (`build.sh` above; the sweeps failed on its harness with
`failed to load source for dependency rmp-serde`). Does that build reproduce their `.eh_frame` records and LSDAs?

## Method

`verify.py --build` runs `build.sh OUT state 16`, `build.sh OUT agents 12` and `build.sh OUT records 10` in a temporary directory and passes every
ELF object each build leaves in `OUT/objects` to `Ledger.add_objects` of
[RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md). A compiled body binds only when it equals
the #115 window outside relocation fields. For each window it requires the bound symbol to be the expected function and
its size to equal the #115 FDE range, and stores the compiled record (range, CFA program, CIE, personality, LSDA, type
table) in `records.jsonl`. Without options `verify.py` rechecks offline that each stored record has the row's digest,
that `unwind.cause(compiled, #115 record)` is the stated verdict, that the row names the owning packet, and that the
window is a registered vaults FDE window; then it runs six negative controls. `imports.py` prints the verdict that
`tools/unwind_registry.py` imports for each window (it re-authenticates every `equal` digest against #115).

## Result (`results.tsv`, `records.jsonl`, `summary.json`, `offline.log`)

| Window | Bytes | Owner packet | Build | Compiled function | FDE B | LSDA B | Verdict |
| --- | ---: | --- | --- | --- | ---: | ---: | --- |
| `0x2248b10` | 3,639 | RE-002-node115-state-sequence-writers | state 16 | `<&mut rmp_serde::encode::Serializer<W,C> as Serializer>::collect_seq` | 84 | 165 | `equal` |
| `0x413fd30` | 3,639 | RE-002-node115-state-sequence-writers | agents 12 | same function, agents build | 84 | 165 | `equal` |
| `0x293f740` | 798 | RE-010-i3925-vaults-relationship | state 16 | `<rmp_serde::encode::Compound<W,C> as SerializeStruct>::serialize_field` | 60 | 0 | `equal` |
| `0x44f8060` | 798 | RE-010-i3925-vaults-relationship | state 16 | the same compiled function | 60 | 0 | `equal` |
| `0x4e0cbf0` | 798 | RE-010-i3925-vaults-relationship | state 16 | the same compiled function | 60 | 0 | `equal` |
| `0x366b850` | 412 | RE-010-i3925-vaults-sub-writers | agents 12 | `<app::sub::SubAccount as Serialize>::serialize` | 76 | 0 | `equal` |
| `0x4d6df50` | 412 | RE-010-i3925-vaults-sub-writers | agents 12 | the same compiled function | 76 | 0 | `equal` |
| `0x366b9f0` | 726 | RE-010-i3925-vaults-sub-writers | records 10 | `<trading_state_encoders::records::SubAccount as Serialize>::serialize` | 76 | 0 | `equal` |
| `0x4d6e440` | 726 | RE-010-i3925-vaults-sub-writers | records 10 | the same compiled function | 76 | 0 | `equal` |

- One compiled body binds each group of copies: the three `serialize_field` windows, each pair of `SubAccount` windows, and (in
  either build) both `collect_seq` windows. Each row compares that one compiled record with the window's own #115 record.
- The same builds also bind windows of other components (`bound` counts in the BUILD line of `offline.log`). They are
  not reported or credited here.
- Negative controls (all rejected, `offline.log`): altered row digest, one flipped CFA program byte, compiled range off by
  one, row moved to a neighbouring start, row dropped, duplicated row.
- Two builds gave byte-identical `results.tsv`, `records.jsonl` and `summary.json`.

## Observations, inferences, unknowns

- Observation: every compared field of the nine compiled records equals the #115 record.
- Inference: none beyond the binding rule; the bodies were already registered windows.
- Unknown: whole-section `.eh_frame` placement; only records are compared. Whether the RE-010 windows' labels name the
  right types is that packet's claim, not checked here.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-unwind-sweep-vaults-state-writers
python3 -B $P/verify.py
python3 -B $P/imports.py
python3 -B $P/verify.py --build
python3 tools/run_tests.py --only tests/test_unwind_sweep_vaults_state_writers_3925_115.py
```

The first two commands need no compiler; the third needs `rustc +1.95.0`, the vendored crates and rmp-serde 1.3.0 in the
cargo registry (about five minutes).
