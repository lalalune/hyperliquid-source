# RE-002 #11364 / #3925 · Vaults unwind: four decoder windows from the foundation SeqMap JSON harness (partial)

- **Component**: `vaults` (issue 3925); unwind records are tracked across components in issue 11364.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `build.sh` of
  [RE-001-node115-foundation-json-harness-neighbours](../RE-001-node115-foundation-json-harness-neighbours/README.md), which runs
  the harness build of [RE-001-node115-foundation-seqmap-json-visitors](../RE-001-node115-foundation-seqmap-json-visitors/README.md)
  (release, 16 codegen units, `-Csave-temps`, `--offline --locked`).
- **Claim**: **partial**. Four vaults windows that no committed ledger gave an unwind verdict now have a machine-checked
  `equal` row (312 FDE bytes, 319 LSDA bytes). No byte window, owner or gate changes.
- **Static only**: the #115 binary is parsed and never executed. Compiled objects are never linked or run.

## Question

The windows below are registered to vaults. Their owners either keep no compilable source (the two RE-010 packets) or
build through a script the unwind sweeps do not run (`build.sh` above). Does that build reproduce their `.eh_frame`
records and LSDAs?

## Method

`verify.py --build` runs `build.sh OUT` in a temporary directory and passes every ELF object it leaves in `OUT/objects` to
`Ledger.add_objects` of [RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md). A compiled body
binds only when it equals the #115 window outside relocation fields. For each window it requires the bound symbol to be
the expected function and its size to equal the #115 FDE range, and stores the compiled record (range, CFA program, CIE,
personality, LSDA, type table) in `records.jsonl`. Without options `verify.py` rechecks offline that each stored record
has the row's digest, that `unwind.cause(compiled, #115 record)` is the stated verdict, that the row names the owning
packet, and that the window is a registered vaults FDE window; then it runs six negative controls. `imports.py` prints
the verdict `tools/unwind_registry.py` imports for each window (it re-authenticates every `equal` digest against #115).
The script is the one of [RE-002-i11364-unwind-sweep-vaults-state-writers](../RE-002-i11364-unwind-sweep-vaults-state-writers/README.md)
with this build and these windows.

## Result (`results.tsv`, `records.jsonl`, `summary.json`, `offline.log`)

| Window | Bytes | Owner packet | Compiled function | FDE B | LSDA B | Verdict |
| --- | ---: | --- | --- | ---: | ---: | --- |
| `0x18c1e80` | 8,286 | RE-001-node115-foundation-json-harness-neighbours | `rmp_serde::decode::Deserializer<R,C>::any_inner` | 84 | 213 | `equal` |
| `0x1811450` | 903 | RE-010-i3925-vaults-tracker-twins | `SubAccountTracker` deserialize `__Visitor::visit_seq` (alt_state_decode::exch) | 84 | 53 | `equal` |
| `0x47e8c70` | 903 | RE-010-i3925-vaults-tracker-twins | the same compiled function | 84 | 53 | `equal` |
| `0x4d62e90` | 650 | RE-010-i3925-vaults-byte-seq | `VaultRelationship` deserialize `__Visitor::visit_seq` (alt_state_decode::trackers) | 60 | 0 | `equal` |

- One compiled body binds both `SubAccountTracker` windows; each row compares it with that window's own #115 record.
- The same build also binds windows of other components (`bound` in the BUILD line of `offline.log`). They are not
  reported or credited here.
- Negative controls (all rejected, `offline.log`): altered row digest, one flipped CFA program byte, compiled range off by
  one, row moved to a neighbouring start, row dropped, duplicated row.
- Two builds gave byte-identical `results.tsv`, `records.jsonl` and `summary.json`.

## Observations, inferences, unknowns

- Observation: every compared field of the four compiled records equals the #115 record.
- Inference: none beyond the binding rule; the bodies were already registered windows.
- Unknown: whole-section `.eh_frame` placement; only records are compared. Whether the RE-010 windows' labels name the
  right types is those packets' claim, not checked here.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-unwind-sweep-vaults-seqmap-json
python3 -B $P/verify.py
python3 -B $P/imports.py
python3 -B $P/verify.py --build
python3 tools/run_tests.py --only tests/test_unwind_sweep_vaults_seqmap_json_3925_115.py
```

The first two commands need no compiler; the third needs `rustc +1.95.0` and the vendored crates (about three minutes).
