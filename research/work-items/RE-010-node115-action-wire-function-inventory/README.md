# RE-010: caller- and data-backed function inventory of action-wire in node #115

> **Superseded count (2026-12-25).** `total_function_windows` of action-wire in `research/progress.json` now comes from
> [RE-010-node115-action-wire-binary-inventory](../RE-010-node115-action-wire-binary-inventory/README.md), which decides the list from the binary. The numbers below are
> derived from the registry; a refresh of this packet must not write its total to `research/progress.json`.

- Component: `action-wire` (issue #3912). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up action-wire, so that `total_function_windows` is a count from rules and not a guess?
- Claim status: the set is an observation under the rules below. The owners of A windows and of M rows are
  provisional (see "Limits").
- Method: the rules and code of [RE-004 fees function inventory](../RE-004-node115-fees-function-inventory/README.md)
  (itself from the staking and node-runtime inventories), with `ME = "action-wire"` and the action-wire seed set M.
  Built on main a928db3458; the compared counts read `research/catalogue/byte-coverage.json` as committed there.
  Every number below is in [offline.log](offline.log).

## Rules

Functions are the complete `.text` FDEs decoded by [RE-001 function owners](../RE-001-node115-function-owners/README.md).
A caller is a direct call, a RIP-relative address reference, a function that references a `.data.rel.ro` vtable
holding the function, or (since 2026-12-23) an indirect call or jump through a `.got` slot whose `R_X86_64_RELATIVE`
addend is the function (rule of [RE-010 action-dispatch inventory](../RE-010-node115-action-dispatch-function-inventory/README.md),
2ae8ac5918). Rows reached that way carry `;got` in their rule.

| Set | Rule |
| --- | --- |
| A | Registered window with component `action-wire` and no `dependency` tag. |
| B `own-location` | Not registered. Its only non-travelling first-party panic Locations are action-wire files (`l1/src/action/`). |
| M `owner-inventory` | Not registered and not proved elsewhere, and either (1) a `type-strings` or `source-path` row of [RE-010 owned inventory](../RE-010-node115-action-wire-owned-inventory/README.md) (loads the serde `FIELDS`/`VARIANTS` slice or the inline wire names of an action-wire type), or (2) a row that RE-001 `owners.tsv.gz` marks `proved` for `component:action-wire` by a binary rule (in practice `own-type`: a serde derive of an action-wire type, which the RE-001 derived-code rule gives to the type owner), or (3) `type-fields`: it loads at least 2 of the serde field names of one struct variant of an action-wire enum, read from the source definition (`TYPE_FIELDS` in [inventory.py](inventory.py): `ValidatorL1VoteAction::E`, names `technicalStaker`, `treasuryStaker`, `treasuryEvmAddress`, `evmRebalanceContract`). Rule `registered-component` is left out: it repeats an old registry label (two such rows, 0x21d8d70 and 0x3b627f0, are no longer registered). |
| C | Not registered, no panic Location, and every caller is in A, B, M or C (repeated until nothing is added). |
| library, open (not counted) | As C, but with a vendored-crate Location (library), or with only `/rustc/` Locations or a proved other owner (open); also B candidates whose Locations are mostly other components (open `location-minority`). |

## Result

| Set | Functions | Bytes | Compared (catalogue) |
| --- | ---: | ---: | ---: |
| A registered | 4,649 | 4,780,491 | 4,649 (1,126 raw-equal), 4,780,491 B |
| B own-location | 0 | 0 | 0 |
| M owner-inventory | 1 | 4,570 | 0 |
| C private callee | 0 | 0 | 0 |
| **Counted** | **4,650** | **4,785,061** | **4,649** |
| library, only action-wire callers | 4 | 14,598 | not counted |
| open, location minority | 3 | 135,006 | not counted |
| open, sysroot Locations only | 0 | 0 | not counted |

`total_function_windows` for action-wire is 4,650: 1,126 raw-equal, 3,522 equal only outside relocation
fields, 1 differing and 0 not compared. Rerun of 2026-12-25 on main `10aff042f7` after a catalogue run (#3929):
the previous count was 4,645. New counted rows: `0x22e7060`, `0x36ac200`, `0x36c3180`, `0x44bd910`, `0x46b9320`, `0x4d90ee0`, `0x4d915c0`, `0x5b58140`. No longer counted: `0x241d410`, `0x4ed9090`, `0x4edcf20`,
because they are now registered to another component or as a dependency, or are no longer reached only from counted rows.
Registered since the last run, already counted or listed before: `0x18138b0`, `0x36c5720`, `0x46d1dd0`, `0x47eafa0`, `0x5b58140`.
The rows that `verify.py` used for its controls are registered now. Registered rows that satisfy the same rule stand in for them,
and a new control checks that the relabelled table passes before it is perturbed.

The earlier runs, newest first. The previous count was 4,645, rerun on main 0b5f178f3a (2026-12-25): 54 A rows join (10 C, 5 library and 2 M rows of the
previous count, and 37 new ones) and 14 leave. The 14 are unit-enum decoders that RE-001-node115-unit-enum-type-ties and
RE-015-node115-chain-awsname-decoders gave to the owner of the enum. One C row is left, `0x36c5720` (851 B), and the lists of M and C rows below describe the previous count.

Previous count: 4,616 (999 raw-equal, 3,598 equal only outside relocations, 2 differing:
`0x46d4190` and `0x3be5030`, 17 not compared). `research/progress.json` stores these inventory values (999 and 3,598); an earlier sync used the rule of 450df4700d (catalogue windows without
a dependency tag: raw-equal, and relocation-qualified but not raw-equal).

- B is empty: the two earlier B rows `0x36aa9a0`, `0x3c267e0` (`l1/src/action/rmp_signable.rs`) are registered now (A).
- M (1): no type-string rows are left (`0x28c0b10`, `0x28c1180` are registered now). M (2): 3 own-type rows, 7,090 B:
  `0x20f00b0` and the `DelayedAction` visit_seq variants `0x18138b0` and `0x47eafa0`
  (called only by the DelayedAction `any_inner` copies `0x18edd30` and `0x4acfff0`). The nested `SpotDeployAction`
  decoders `0x3b3a5a0` and `0x3b2db30` are registered now (A). M (3): 3 type-fields rows, 14,748 B,
  `ValidatorL1VoteAction` serializer bodies not yet registered: `0x46d1dd0` (issue list), `0x290fc40`,
  `0x46cf1e0`.
- C (10): `0x14ceb60`, `0x25120e0`, `0x25125d0`, `0x28dde70`, `0x36ac420`, `0x3be5340`, `0x3c262a0`, `0x3da03c0`,
  `0x53a7cd0`, `0x5b49490` (the VoteGlobalAction serializer `0x46bd4e0` is registered now, A). The `.got` rule adds one C row: `0x14ceb60` (1,068 B), reached
  only through slot `0x64e0128` from the Agent typed digest `0x46e1cb0` (A); it calls the registered "Agent type hash"
  `0x14cef90` through slot `0x64e0130`. It also adds one library row, `0x3c027e0` (indexmap). `0x399b640` and
  `0x3a14ee0` (M before) are registered now (A).
- No B or M row is a direct caller of a C row on this main; verify.py's drop-one-seed control therefore drops an A
  caller of a C row (`seed_set` in [offline.log](offline.log)).

## Drop glue tagged rust-core (2026-12-23)

The first run (01a4380684) found 37 A windows (16,639 B) that RE-001 `owners.tsv.gz` proves to be drop glue,
`sysroot:core` by rule `drop-slot` (5: `drop_in_place` of `Action`, `Hip3DeployAction`, `VoteGlobalAction` and two
action error drops) or `copy` (32: the same code and destinations as a registered `foundation`/`rust-core` drop of
`UnvalidatedMap`, `PricedTemplateInstance` or an `L1Map`-shaped enum, or as the `SetUsdcEvmContract` drop). The RE-001
convention files drop glue under sysroot:core, and node-runtime applied it by keeping the component and adding
`dependency: rust-core`. [drop_glue_moves.py](drop_glue_moves.py) does the same here: it re-reads every `copy` twin from
the image (normalized instructions equal; every outside destination the same address or two windows with the same
label), writes [drop-glue-moves.tsv](drop-glue-moves.tsv), tags the 37 windows and appends them to RE-001
`moved-windows.tsv`. Ids, extents, labels, sources and evidence are unchanged. They are no longer first-party credit and
no longer in A; `--self-test` rechecks the stored table. All 37 twin checks pass ([offline.log](offline.log)).

## Limits

- The vote_global execution bodies `0x28cd7a0`, `0x538cd30`, `0x5397b50` (135,006 B) name vote_global.rs once and
  assets and dex-registry files three times each; the owner table leads them to dex-registry. Not counted.
- `0x5b58140` (Hip3DeployAction clone, 6,219 B) has only sysroot `alloc` Locations; not counted.
- 600 A windows (698,979 B) have another owner or none in `owners.tsv.gz` (mostly `lead` rows; listed by checks.py in
  [offline.log](offline.log)). The 37 `proved sysroot:core` drop glues are tagged now (below); 9 are
  `proved component:transport` (GossipPriorityGasAuctionChange visitors, moved to action-wire after the table was
  written). These are review items. Each start is in exactly one set, so nothing is counted twice.
- `0x5b6ee00`, named in the issue, is registered `abci:rust-alloc`; `0x433e7a0`, `0x14cfa80`, `0x30a0690` are
  not reached from the action-wire set at all.

## QuorumStatus derive windows moved to abci (2026-12-23)

Three windows of [RE-010-alt-action-deserializers](../RE-010-alt-action-deserializers/README.md) were registered as
`foundation` with `dependency: vendored-crates` and the default label "caller not established":
`0x288a160` and `0x535af40` (351 B each, the rmp_serde `__Visitor::visit_enum` of the `QuorumStatus<V>` derive) and
`0x289be20` (931 B, serde_json `QuorumStatus<V>::deserialize`). Their compiled source symbols name the QuorumStatus
derive, RE-001 `type-owners.tsv` gives `QuorumStatus` to `abci` (reviewed), and the RE-001 rule "Dependency tag on
derived code" gives derived code to the type owner without a tag. Both visit_enum copies pass the literal
`VoteGlobalAction` (`lea rdx` at `0x288a1ff` and `0x535afdf`) to the inlined `V::deserialize`, so V is
`VoteGlobalAction` there; for `0x289be20` V is not read from the body. [quorum_moves.py](quorum_moves.py) checks this,
and `--apply` set component `abci`, removed the tag, set the labels and appended the rows to RE-001
`moved-windows.tsv` ([quorum-moves.log](quorum-moves.log)). Ids, extents, sources and evidence are unchanged. None of the
three was in the action-wire inventory, so the counts above do not change.

Not changed (open for the abci and foundation leads): about 30 other `QuorumStatus<V>` derive windows (for example
`0x2889930`-`0x288a010`, `0x535ace0`-`0x535b520`, `0x289aae0`-`0x289bb10`) are registered `foundation` without a tag.

## UserAbstraction visitors moved to exchange (2026-12-23)

`0x4d6ae30` (enum `visit_bytes`, 808 B) and `0x4d6b160` (enum `visit_str`, 263 B) were registered `action-wire`.
Both load the `.data.rel.ro` name array `0x649c238`, whose 11 names are the serde names and aliases of
`UserAbstraction` (`d, default, dexAbstraction, e, disabled, i, z, u, unifiedAccount, p, portfolioMargin`). RE-001
`type-owners.tsv` gives `UserAbstraction` to `exchange` (reviewed), and the same visitors in other units are already
registered `exchange` (`0x23c5330`, `0x3bdd050`). [user_abstraction_moves.py](user_abstraction_moves.py) checks this,
and `--apply` set component `exchange` and the labels and appended the rows to RE-001 `moved-windows.tsv`
([user-abstraction-moves.log](user-abstraction-moves.log)). Ids, extents, sources and evidence are unchanged. Both were A
windows; the counts above are from the rerun after the move. The name array `0x649c238` itself is left unregistered
(see [RE-010-node115-action-wire-serde-name-arrays](../RE-010-node115-action-wire-serde-name-arrays/README.md)).

## Checks

[verify.py](verify.py) checks the table against the binary only: every row is a complete FDE, every B row fits its
Location rule, every M row is a seed row, every C row has no Location and only counted callers, and the totals equal
`summary.json`. Negative controls: dropping the B or M row that a C row is called from breaks the caller rule, and
moving one C start by 4 bytes is rejected. Both hold. [checks.py](checks.py) prints where each issue 3912 start sits
and the A windows the owner table assigns elsewhere.

Reproduce: `python3 research/work-items/RE-010-node115-action-wire-function-inventory/inventory.py`, then
`verify.py` and `checks.py`; test `tests/test_action_wire_function_inventory_115.py`.
