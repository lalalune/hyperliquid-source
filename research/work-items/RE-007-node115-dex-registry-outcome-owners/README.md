# RE-007 #3920 · Outcome-deployment windows registered as `dex-registry`: 86 move to their owners

Component `dex-registry` (lead), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Pinned against main `2aea4c2465` (rule R rows: `4d6d4d4bf8`; `0x5274280`: `2ab9d1e646`).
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
- **G** (rows still open): walk up at most four levels of direct callers through functions that are not
  registered first-party windows (dependency-tagged or unregistered generic serde code; function extents from
  `tools/fde_extents.py`). The first level that reaches registered first-party windows decides when they all belong
  to one component (the code that instantiated the generic).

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

## Observations: decided by callers (39 moved, 19,136 B)

| Start | Bytes | Owner | Rule | Label before | Callers (C: registered component at pin) |
| --- | ---: | --- | --- | --- | --- |
| `0x1864ff0` | 220 | exchange | C | OutcomeSpec MessagePack visit_seq over bin bytes, SeqDeserialize | 0x1c441c0:exchange |
| `0x2272770` | 1,180 | action-wire | C | RegisterQuestion owned MessagePack vector of name-description pa | 0x29090a0:action-wire |
| `0x22755b0` | 1,152 | action-wire | C | RegisterQuestion fallible MessagePack vector of name-description | 0x2909480:action-wire |
| `0x22e6f10` | 163 | action-wire | C | MessagePack encoder of a two-string tuple struct in outcome spec | 0x28ff740:action-wire |
| `0x22e6fc0` | 156 | action-wire | C | MessagePack encoder of a two-string tuple struct in outcome spec | 0x28ffab0:action-wire |
| `0x2889450` | 526 | action-wire | G | dex-registry dex-registry enum visit_bytes [standaloneOutcome, q | walk 2 levels: action-wire |
| `0x2889660` | 540 | action-wire | G | dex-registry enum visit_bytes [standaloneOutcome, question, ques | walk 2 levels: action-wire |
| `0x2889880` | 162 | action-wire | G | l1/dex_registry OutcomeEntryKind (3-variant) RMP visit_str (0x28 | walk 3 levels: action-wire |
| `0x28ffcd0` | 365 | action-wire | C | dex-registry struct serialize OutcomeMetaDetails (0x28ffcd0) | 0x255f1c0:foundation/vendored-crates, 0x29032d0:action-wire |
| `0x28ffe40` | 497 | action-wire | C | dex-registry struct serialize OutcomeMetaDetails (0x28ffe40) | 0x2522fd0:action-wire/vendored-crates, 0x2904810:action-wire |
| `0x2908b30` | 812 | action-wire | C | OutcomeArgs MessagePack encoder (0x2908b30) | 0x21f5cd0:foundation/vendored-crates, 0x2901c80:action-wire |
| `0x29090a0` | 983 | action-wire | C | RegisterQuestion MessagePack encoder (0x29090a0) | 0x2901c80:action-wire |
| `0x29098c0` | 573 | action-wire | G | dex-registry struct serialize OutcomeTemplateKeyword (0x29098c0) | walk 2 levels: action-wire |
| `0x2909c40` | 284 | action-wire | G | dex-registry struct serialize OutcomeTemplateKeyword (0x2909c40) | walk 2 levels: action-wire |
| `0x2ed83c0` | 326 | info-api | G | dex-registry struct serialize OutcomeVoteEntry (0x2ed83c0) | walk 2 levels: info-api |
| `0x2ee2640` | 362 | info-api | G | dex-registry struct serialize OutcomeTemplateApi (0x2ee2640) | walk 2 levels: info-api |
| `0x2f10ab0` | 365 | action-wire | C | dex-registry struct serialize OutcomeMetaDetails (0x2f10ab0) | 0x2eac3b0:foundation/vendored-crates, 0x2f10d70:action-wire |
| `0x2f129d0` | 284 | action-wire | G | dex-registry struct serialize OutcomeTemplateKeyword (0x2f129d0) | walk 2 levels: action-wire |
| `0x2f164a0` | 408 | info-api | G | dex-registry struct serialize SettledQuestionApi (0x2f164a0) | walk 2 levels: info-api |
| `0x2f16880` | 381 | info-api | C | dex-registry struct serialize QuestionMetaApi (0x2f16880) | 0x2ef7df0:info-api |
| `0x2f16a00` | 378 | info-api | C | OutcomeMeta JSON encoder (0x2f16a00) | 0x2efecb0:info-api |
| `0x2f16b80` | 514 | info-api | G | OutcomeSpec JSON encoder (0x2f16b80) | walk 2 levels: info-api |
| `0x2f16d90` | 514 | info-api | G | OutcomeSpec JSON encoder (0x2f16d90) | walk 2 levels: info-api |
| `0x2f16fa0` | 326 | info-api | G | dex-registry struct serialize QuestionMeta (0x2f16fa0) | walk 2 levels: info-api |
| `0x2f170f0` | 284 | info-api | C | dex-registry struct serialize OutcomeDeployerLimits (0x2f170f0) | 0x2efd690:info-api |
| `0x3675b90` | 156 | action-wire | C | MessagePack encoder of a two-string tuple struct in outcome spec | 0x44b81c0:action-wire |
| `0x3675c30` | 163 | action-wire | C | MessagePack encoder of a two-string tuple struct in outcome spec | 0x44b83e0:action-wire |
| `0x445c430` | 526 | action-wire | G | dex-registry dex-registry enum visit_bytes [standaloneOutcome, q | walk 2 levels: action-wire |
| `0x445c640` | 540 | action-wire | G | dex-registry enum visit_bytes [standaloneOutcome, question, ques | walk 2 levels: action-wire |
| `0x445c860` | 162 | action-wire | G | l1/dex_registry OutcomeEntryKind (3-variant) RMP visit_str (0x44 | walk 3 levels: action-wire |
| `0x44b8750` | 497 | action-wire | C | dex-registry struct serialize OutcomeMetaDetails (0x44b8750) | 0x44bb100:action-wire, 0x4624cc0:action-wire/vendored-crates |
| `0x44be0a0` | 460 | action-wire | C | Outcome template role pretty JSON writer (0x44be0a0) | 0x44b9c50:action-wire |
| `0x44bf4c0` | 812 | action-wire | C | OutcomeArgs MessagePack encoder (0x44bf4c0) | 0x4127f30:foundation/vendored-crates, 0x44ba320:action-wire |
| `0x44bfa30` | 983 | action-wire | C | RegisterQuestion MessagePack encoder (0x44bfa30) | 0x44ba320:action-wire |
| `0x44c0250` | 573 | action-wire | G | dex-registry struct serialize OutcomeTemplateKeyword (0x44c0250) | walk 2 levels: action-wire |
| `0x50b98d0` | 540 | action-wire | G | dex-registry enum visit_bytes [standaloneOutcome, question, ques | walk 2 levels: action-wire |
| `0x50b9af0` | 162 | action-wire | G | l1/dex_registry OutcomeEntryKind (3-variant) RMP visit_str (0x50 | walk 3 levels: action-wire |
| `0x50bc720` | 156 | action-wire | G | MessagePack encoder of a two-string tuple struct in outcome spec | walk 2 levels: action-wire |
| `0x5274280` | 1,651 | exchange | C | Outcome permission association MessagePack sequence loop (0x5274 | 0x53638e0:exchange |

`0x5274280` was kept at first, because its only caller `0x53638e0` was a `dex-registry` window then. That caller has been in
`exchange` since `2b60f1443a`: its one call site `0x4d7bba1` lies in the outcome deployer writer `0x4d7b9d0`, right after the key
`sd` (`0x4d7bb78`). The loop writes its keys through `0x4d7ca30`, the `OutcomeSubDeployerActionVariant` serializer in `exchange`.

`0x2272770`'s only caller `0x29090a0` is itself an open row here and is decided `action-wire` by its caller
`0x2901c80`. The three-variant enum `[standaloneOutcome, question, questionOutcome]` (no name near its slice) is
reached from `action-wire` decoders through generic serde code, as RE-001 lists the `UnvalidatedTemplateRole`
decoders under `action-wire`. The `info-api` rows are serialize-only (no `FIELDS` slice).

In all: action-wire 54 (42,555 B), exchange 21 (13,923 B), info-api 9 (3,493 B) by rules V/F/C/G, plus 2 (958 B) by rule R below: info-api 11 (4,451 B). 3 of the moved windows (3,983 B) keep their `vendored-crates` dependency tag
and were not first-party credit before or after. Ids, extents, sources and evidence are unchanged; only `component`
and `label` change. No window is newly registered or newly matched. `verify.py --apply` made the shard edits, and
every move is appended to RE-001 `moved-windows.tsv` so packets built before it replay the old owners.

## Decided by reference chain (rule R: 2 moved, 958 B)

Neither row has a direct rel32 caller. Each is called only through a `.got` slot (`R_X86_64_RELATIVE`
addend = the function): `call [rip+0x64e7068]` (twice) in `0x2a3a2c0` and `call [rip+0x64e7070]` (twice) in
`0x2a3ceb0` (observed; the decoded-instruction scan is in verify.py, raw rows in offline.log).

| Start | Bytes | Chain (each hop is the only referencing function) | Owner |
| --- | ---: | --- | --- |
| `0x2f17210` | 409 | `0x2a3a2c0` (closure, unregistered) <- `0x29dcc70` (lock scope, registered foundation) <- `0x2979280` | info-api |
| `0x2f173b0` | 549 | `0x2a3ceb0` (closure, unregistered) <- `0x29c7e40` (lock scope, registered foundation) <- `0x2979e70` | info-api |

The tops `0x2979280` and `0x2979e70` are registered `info-api` windows that RE-001 proves by their own
Location `info_server/src/abci_state_info_handler.rs:81`. The closures take a parking_lot read lock, look the id up
in an `IndexMap` and call the row to clone the record into the response (inference from callees: `indexmap`
`get_index_of`, `parking_lot` `lock_shared_slow`/`unlock_shared_slow`). The lock scopes are generic bodies
registered under `foundation`, so rule G would have stopped there; rule R names the chain explicitly and verify.py
checks every hop. A rel32-shaped byte run at `0x2f171f3` that "targets" `0x2f173b0` is not an instruction
operand (inside `0x2f170f0`'s `call 0x2ef3770`) and is ignored by the decoded scan.

The two closures `0x2a3a2c0` (3,238 B) and `0x2a3ceb0` (2,830 B) are unregistered; by the same chain they are
`info-api` code (RE-001 lists them as `lead` `info-api`).

## Limits

- The name is the nearest type-name load to the slice load; a derive could in principle load an unrelated name nearer.
- Rules C and G see direct calls only (rule R also follows `.got` calls, for the listed chains only) (rel32 `call`/`jmp`); vtable and function-pointer uses are not followed. Rule G
  credits a generic body to the first-party code that instantiated it, as the function inventory's rule 8 does.
- Owners of names come from `type-owners.tsv` (input, not re-derived here).
- RE-001 owners.tsv.gz still records `registered-claim` / `dex-registry` for these rows; that file is regenerated
  by its own packet.
