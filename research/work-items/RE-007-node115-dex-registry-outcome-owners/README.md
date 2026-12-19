# RE-007 #3920 · Outcome-deployment windows registered as `dex-registry`: 45 move to their type owners

Component `dex-registry` (lead), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Pinned against main `2aea4c2465`.
Static reads of the ELF only (sections, `R_X86_64_RELATIVE` relocations, capstone). No execution.
`python3 verify.py` re-derives every row; its output is [offline.log](offline.log) (`RESULT PASS`);
the rows are in [decisions.json](decisions.json).

## Why

86 registered `dex-registry` windows (60,929 B) carry outcome or question labels. RE-001 owners gives most of
them only the rule `registered-claim` ("its label names no type or path that agrees"), and the component's
scope is DEX metadata and the clearinghouse registry. Outcome deployment is handled in
`l1/src/exchange/impl_outcome_deploy.rs` and `impl_outcome.rs` (Location strings in the ELF), and RE-001
`type-owners.tsv` gives the outcome types to `exchange` and `action-wire`. Several labels name types that the
binary does not name (`OutcomeDeployAction`, `OutcomeTemplateAction`, `OutcomeFieldType`, `OutcomeTokenOp`,
`OutcomeTemplateMeta`, `OutcomeTemplateFee`, `QuoteOutcomeDesc3`): review rule (h).

## Method (verify.py)

For each such window the type is read from the binary:

- **V**: the window loads a `VARIANTS` slice (`&[&str]` in `.data.rel.ro`, relocated entries). Other loads of
  the same slice pass it to `deserialize_enum(name, VARIANTS, ..)`; the type-name string loaded nearest to such a
  load is the enum.
- **F**: the window's field-key strings (lea plus length) equal, as a set, the first n entries of a `FIELDS`
  slice. The type-name string loaded nearest to a load of that slice (`deserialize_struct(name, FIELDS, ..)`) is
  the struct.

A load counts only when the count n appears as a `mov` immediate within 64 bytes, so a longer slice that starts
with the same names is not taken. A name counts only when it is a type in `type-owners.tsv`; the window moves only
when exactly one name results, and its owner is that table's owner. Labels lose the `l1/dex_registry` /
`dex-registry` prefix and the invented type name, and gain the owner and the binary type name.

## Observations: moved (45 windows, 40,835 B)

| Type (binary string) | Owner | type-owners basis | Method | Windows | Bytes | Starts |
| --- | --- | --- | --- | ---: | ---: | --- |
| `Hint` | exchange | reviewed | V | 5 | 1,312 | `0x25d3240`, `0x25d3340`, `0x44622a0`, `0x44623c0`, `0x5478dd0` |
| `OutcomeSubDeployerActionVariant` | exchange | reviewed | V | 10 | 8,984 | `0x2748820`, `0x2748e10`, `0x2749410`, `0x2749530`, `0x3bdfd00`, `0x3be02f0`, `0x3be08f0`, `0x3be0a10`, `0x4d6c110`, `0x4d6c710` |
| `UserOutcomeAction` | action-wire | file | V | 4 | 1,718 | `0x28813f0`, `0x2881670`, `0x2881900`, `0x28819f0` |
| `OutcomeDeployOperation` | action-wire | reviewed | V | 10 | 21,217 | `0x2886700`, `0x28874c0`, `0x2888290`, `0x2888560`, `0x445a030`, `0x445adf0`, `0x445bbc0`, `0x445bea0`, `0x50b8080`, `0x50b8e50` |
| `RegisterTemplateArgs` | action-wire | reviewed | F | 4 | 1,792 | `0x2901190`, `0x29012e0`, `0x2f10c20`, `0x44b9c50` |
| `UnvalidatedTemplateInstance` | exchange | split | F | 4 | 1,756 | `0x29082d0`, `0x2908420`, `0x2f12730`, `0x44bef60` |
| `RegisterTokensAndOutcomeArgs` | action-wire | reviewed | F | 6 | 2,954 | `0x29086e0`, `0x2908830`, `0x2908e60`, `0x2f12880`, `0x44bf220`, `0x44bf7f0` |
| `RegisterTokensAndQuestionArgs` | action-wire | reviewed | F | 2 | 1,102 | `0x2909480`, `0x44bfe10` |

`Hint` is read by prefix: no length is loaded next to its name, and the following `.rodata` bytes start another
string (`Bole...`). `UnvalidatedTemplateInstance` has basis `split` in the table (expecting windows `exchange`,
decoders `action-wire`); the table's owner is `exchange`, and this packet uses it.

Ids, extents, sources and evidence are unchanged; only `component` and `label` change. No window is newly
registered or newly matched. `verify.py --apply` made the shard edits.

## Unresolved: stay `dex-registry` (41 windows, 20,094 B)

| Evidence | Bytes | Starts |
| --- | ---: | --- |
| (no slice and fewer than two field keys) | 9,545 | `0x1864ff0`, `0x2272770`, `0x22755b0`, `0x22e6f10`, `0x22e6fc0`, `0x2908b30`, `0x29090a0`, `0x2f17210`, `0x2f173b0`, `0x3675b90`, `0x3675c30`, `0x44bf4c0`, `0x44bfa30`, `0x50bc720`, `0x5274280` |
| VARIANTS 0x643ff78 x3 [standaloneOutcome, question, questionOutcome] | 1,228 | `0x2889450`, `0x2889660`, `0x2889880` |
| FIELDS 0x6440760,0x648c1d0,0x64a1358 = {details, nameAndDescription, outcome, settleFraction} | 1,724 | `0x28ffcd0`, `0x28ffe40`, `0x2f10ab0`, `0x44b8750` |
| FIELDS 0x6440900,0x6440860,0x648c370,0x648c2d0,0x64a1458 = {id, keywordToValue} | 1,714 | `0x29098c0`, `0x2909c40`, `0x2f129d0`, `0x44c0250` |
| FIELDS none = {amount, choice, id} | 326 | `0x2ed83c0` |
| FIELDS none = {description, id, name, role} | 362 | `0x2ee2640` |
| FIELDS none = {description, fallbackOutcome, name, question, settledNamedOutcomes} | 408 | `0x2f164a0` |
| FIELDS none = {description, fallbackOutcome, name, namedOutcomes, question} | 381 | `0x2f16880` |
| FIELDS none = {deployers, feeScale, outcomes, questions} | 378 | `0x2f16a00` |
| FIELDS none = {deployerFeeScale, description, name, outcome, quoteToken, sideSpecs, venue} | 1,028 | `0x2f16b80`, `0x2f16d90` |
| FIELDS none = {description, name, question} | 326 | `0x2f16fa0` |
| FIELDS none = {nActiveOutcomesRemaining, nDailyOutcomesRemaining} | 284 | `0x2f170f0` |
| VARIANTS 0x648b1b8 x3 [standaloneOutcome, question, questionOutcome] | 1,228 | `0x445c430`, `0x445c640`, `0x445c860` |
| FIELDS none = {parent, question, questionOutcome, sideNames, standaloneOutcome} | 460 | `0x44be0a0` |
| VARIANTS 0x64a10f0 x3 [standaloneOutcome, question, questionOutcome] | 702 | `0x50b98d0`, `0x50b9af0` |

These are outcome and question code too (field names `outcome`, `question`, `namedOutcomes`, `settleFraction`),
so their `dex-registry` owner is doubtful, but this packet has no binary type name for them. `FIELDS none` means no
slice holds exactly those names (a serialize-only type). The two-field `{id, keywordToValue}` slice `0x6440900`,
the four-field slice `0x6440760` (`outcome`, `settleFraction`, ...) and the three-variant slices have no load with
the count next to a name. Next step: decide them by callers.

## Limits

- The name is the nearest type-name load to the slice load; a derive could in principle load an unrelated name
  nearer.
- Owners come from `type-owners.tsv` (input, not re-derived here).
- RE-001 owners.tsv.gz still records `registered-claim` / `dex-registry` for these rows; that file is regenerated
  by its own packet.
