# Sub-deployer action to user-set L1Map rows visitors, second crate copy (0x598b020, 0x59a4bc0)

Status: **matches** for two #115 functions (2,038 B, 1,906 raw-equal bytes; every byte outside the relocated
fields is equal). Compiled from source with rustc 1.95.0 (ThinLTO, 16 codegen units, prefixed jemalloc,
`-Cllvm-args=-import-instr-limit=60`), compared post-ThinLTO with census.py from RE-008-alt-state-decoders.

| Window | Bytes | Function |
|---|---:|---|
| 0x598b020-0x598b47f | 1119 | `L1Map<Hip3SubDeployerActionVariant, BTreeSet<User>>` Rows::visit_map, rmp MapAccess |
| 0x59a4bc0-0x59a4f57 | 919 | same type, Rows::visit_seq, rmp SeqAccess |

## Observations, inferences, unknowns
- Observed: both equal the probe body outside relocations; census.py classifies every relocated field.
- Observed: 0x598b020 differs from the first-copy visitor 0x3760a20 (RE-001-node115-foundation-rmp-user-sets,
  the same type) in one instruction, the hinted-capacity store (`mov [rsp+8], r12` against `mov [rsp+8], 0`).
- Observed: 0x59a4bc0 differs from the registered visit_seq 0x5993c40 (unit-sweep packet, another key type) in one
  instruction, `cmp al, 0x17` against `cmp al, 5`: the niche value that marks a missing key. For
  Hip3SubDeployerActionVariant (15 unit variants after an 8-variant payload enum) that niche is 23 = 0x17.
- Inferred: both windows read `L1Map<Hip3SubDeployerActionVariant, BTreeSet<User>>`. The type names are the
  layout stand-ins of the first-copy packet, not the node's own names.
- Not matched here: the `OutcomeSubDeployerActionVariant` map built alongside; no uncovered #115 function equals it.

## Source and build devices
`harness/` is a copy of ../RE-001-node115-foundation-rows-hinted-second-copy/harness with `l/src/deployers.rs`
added and called from `exercise_all` (the two enums as in the rmp-user-sets packet). The import limit 60 is a
build device (as in RE-001-foundation-user-sets); at the default limit census.py selects no window from this
build (offline.log keeps both runs' census lines from the exploration as transcribed below).

## Reproduce
`bash research/work-items/RE-001-node115-foundation-deployer-sets-hinted/build.sh $OUT` from the repository root
builds and runs census.py --verify --rebuild. offline.log holds the commands and outputs. census.json symbols
were rewritten after `--write` to the labels in the table.
