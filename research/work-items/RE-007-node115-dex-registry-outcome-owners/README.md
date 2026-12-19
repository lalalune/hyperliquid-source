# RE-007 #3920 · Outcome-deployment windows registered as `dex-registry`: 64 move to their owners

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
- **C** (rows V and F leave open): the direct callers (rel32 `call`/`jmp`) that lie in registered first-party
  windows without a dependency tag all belong to one component; iterated to a fixpoint over the open rows, so a
  helper called only by another open row takes that row's decision.

A load counts only when the count n appears as a `mov` immediate within 64 bytes, so a longer slice that starts
with the same names is not taken. A name counts only when it is a type in `type-owners.tsv`; the window moves only
when exactly one name results, and its owner is that table's owner. Labels lose the `l1/dex_registry` /
`dex-registry` prefix and the invented type name, and gain the owner and the binary type name.

## Observations: moved by type name (45 windows, 40,835 B)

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

## Observations: decided by callers (19 moved, 10,007 B; 1 kept)

| Start | Bytes | Owner | Label before | Direct callers (registered component at pin) |
| --- | ---: | --- | --- | --- |
| `0x1864ff0` | 220 | exchange | OutcomeSpec MessagePack visit_seq over bin bytes, SeqDeserializer<Copi | 0x1c441c0:exchange |
| `0x2272770` | 1,180 | action-wire | RegisterQuestion owned MessagePack vector of name-description pairs (0 | 0x29090a0:action-wire |
| `0x22755b0` | 1,152 | action-wire | RegisterQuestion fallible MessagePack vector of name-description pairs | 0x2909480:action-wire |
| `0x22e6f10` | 163 | action-wire | MessagePack encoder of a two-string tuple struct in outcome specs (0x2 | 0x28ff740:action-wire |
| `0x22e6fc0` | 156 | action-wire | MessagePack encoder of a two-string tuple struct in outcome specs (0x2 | 0x28ffab0:action-wire |
| `0x28ffcd0` | 365 | action-wire | dex-registry struct serialize OutcomeMetaDetails (0x28ffcd0) | 0x255f1c0:foundation/vendored-crates, 0x29032d0:action-wire |
| `0x28ffe40` | 497 | action-wire | dex-registry struct serialize OutcomeMetaDetails (0x28ffe40) | 0x2522fd0:action-wire/vendored-crates, 0x2904810:action-wire |
| `0x2908b30` | 812 | action-wire | OutcomeArgs MessagePack encoder (0x2908b30) | 0x21f5cd0:foundation/vendored-crates, 0x2901c80:action-wire |
| `0x29090a0` | 983 | action-wire | RegisterQuestion MessagePack encoder (0x29090a0) | 0x2901c80:action-wire |
| `0x2f10ab0` | 365 | action-wire | dex-registry struct serialize OutcomeMetaDetails (0x2f10ab0) | 0x2eac3b0:foundation/vendored-crates, 0x2f10d70:action-wire |
| `0x2f16880` | 381 | info-api | dex-registry struct serialize QuestionMetaApi (0x2f16880) | 0x2ef7df0:info-api |
| `0x2f16a00` | 378 | info-api | OutcomeMeta JSON encoder (0x2f16a00) | 0x2efecb0:info-api |
| `0x2f170f0` | 284 | info-api | dex-registry struct serialize OutcomeDeployerLimits (0x2f170f0) | 0x2efd690:info-api |
| `0x3675b90` | 156 | action-wire | MessagePack encoder of a two-string tuple struct in outcome specs (0x3 | 0x44b81c0:action-wire |
| `0x3675c30` | 163 | action-wire | MessagePack encoder of a two-string tuple struct in outcome specs (0x3 | 0x44b83e0:action-wire |
| `0x44b8750` | 497 | action-wire | dex-registry struct serialize OutcomeMetaDetails (0x44b8750) | 0x44bb100:action-wire, 0x4624cc0:action-wire/vendored-crates |
| `0x44be0a0` | 460 | action-wire | Outcome template role pretty JSON writer (0x44be0a0) | 0x44b9c50:action-wire |
| `0x44bf4c0` | 812 | action-wire | OutcomeArgs MessagePack encoder (0x44bf4c0) | 0x4127f30:foundation/vendored-crates, 0x44ba320:action-wire |
| `0x44bfa30` | 983 | action-wire | RegisterQuestion MessagePack encoder (0x44bfa30) | 0x44ba320:action-wire |
| `0x5274280` | 1,651 | dex-registry | Outcome permission association MessagePack sequence loop (0x5274280) | 0x53638e0:dex-registry |

`0x2272770`'s only caller `0x29090a0` is itself an open row here and is decided `action-wire` by its caller `0x2901c80`.
The three `info-api` rows are serialize-only (no `FIELDS` slice) and called only by `info-api` windows.

In all: action-wire 41 (37,527 B), exchange 20 (12,272 B), info-api 3 (1,043 B). 2 of the moved windows (2,332 B) keep their `vendored-crates` dependency tag
and were not first-party credit before or after. Ids, extents, sources and evidence are unchanged; only `component`
and `label` change. No window is newly registered or newly matched. `verify.py --apply` made the shard edits, and
every move is appended to RE-001 `moved-windows.tsv` so packets built before it replay the old owners.

## Unresolved: stay `dex-registry` (21 windows, 8,436 B)

| Evidence | Bytes | Starts (callers) |
| --- | ---: | --- |
| VARIANTS 0x643ff78 x3 [standaloneOutcome, question, questionOutcome] | 1,228 | `0x2889450` (0x1face60:foundation/vendored-crates), `0x2889660` (0x19ffad0:foundation/vendored-crates, 0x1faf200:foundation/vendored-crates), `0x2889880` (0x19ffad0:foundation/vendored-crates) |
| FIELDS 0x6440900,0x6440860,0x648c370,0x648c2d0,0x64a1458 = {id, keywordToValue} | 1,714 | `0x29098c0` (0x2542000:foundation/vendored-crates, 0x2945630:action-wire/vendored-crates), `0x2909c40` (0x258b960:foundation/vendored-crates, 0x25b89f0:foundation/vendored-crates), `0x2f129d0` (0x2ead6c0:foundation/vendored-crates, 0x2ec1510:foundation/vendored-crates), `0x44c0250` (0x45015e0:action-wire/vendored-crates, 0x4624990:foundation/vendored-crates) |
| FIELDS none = {amount, choice, id} | 326 | `0x2ed83c0` (0x2eafb90:foundation/vendored-crates) |
| FIELDS none = {description, id, name, role} | 362 | `0x2ee2640` (0x2eb5000:foundation/vendored-crates) |
| FIELDS none = {description, fallbackOutcome, name, question, settledNamedOutcomes} | 408 | `0x2f164a0` (no direct caller) |
| FIELDS none = {deployerFeeScale, description, name, outcome, quoteToken, sideSpecs, venue} | 1,028 | `0x2f16b80` (no direct caller), `0x2f16d90` (0x2ebdad0:foundation/vendored-crates) |
| FIELDS none = {description, name, question} | 326 | `0x2f16fa0` (no direct caller) |
| (no slice, fewer than two field keys) | 1,114 | `0x2f17210` (no direct caller), `0x2f173b0` (no direct caller), `0x50bc720` (no direct caller) |
| VARIANTS 0x648b1b8 x3 [standaloneOutcome, question, questionOutcome] | 1,228 | `0x445c430` (0x3944650:foundation/vendored-crates), `0x445c640` (0x3065840:foundation/vendored-crates, 0x3941420:foundation/vendored-crates), `0x445c860` (0x3065840:foundation/vendored-crates) |
| VARIANTS 0x64a10f0 x3 [standaloneOutcome, question, questionOutcome] | 702 | `0x50b98d0` (0x4bb7ac0:foundation/vendored-crates, 0x5685e90:foundation/vendored-crates), `0x50b9af0` (0x4bb7ac0:foundation/vendored-crates) |

These are outcome and question code too, so their `dex-registry` owner is doubtful, but no binary type name or
single first-party caller component decides them: their callers are dependency-tagged generic serde code or not
registered. Next step: follow the callers' callers.

## Limits

- The name is the nearest type-name load to the slice load; a derive could in principle load an unrelated name nearer.
- Rule C sees direct calls only; vtable and function-pointer uses are not followed, and a caller outside every
  registered window is ignored.
- Owners of names come from `type-owners.tsv` (input, not re-derived here).
- RE-001 owners.tsv.gz still records `registered-claim` / `dex-registry` for these rows; that file is regenerated
  by its own packet.
