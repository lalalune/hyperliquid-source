# RE-001: owners for 150 generic MessagePack reader windows under foundation, from model role and call graph

- Component: `foundation` (issue #3906).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Addresses are ELF virtual addresses. The binary is read as data and never run.
- Claim status: ownership and label correction. No bytes are newly compared, no window is added or withdrawn, and no
  gate changes. Ids, extents, sources, relocations and evidence of the windows are unchanged; only `component` and `label`.

## Why

442 windows (556,815 bytes) from the RE-002 `elf-rmp-message-readers`, `elf-rmp-struct-readers` and
`elf-rmp-action-readers` packets were still registered under foundation with generic labels such as
"MessagePack struct reader family (0x...)". Their code holds no serde derive string (`struct T with N elements`) of its
own, so [RE-001-node115-foundation-type-reader-owners](../RE-001-node115-foundation-type-reader-owners/README.md) kept them.
Most are field visitors (`visit_bytes`, `visit_str`) and `visit_seq` bodies of other components types.

## Method ([verify.py](verify.py))

A window is relabelled only when two independent sources name the same single type:

1. **Compiled model.** The packet matched the window against a compiled body; `records.json` gives that body role,
   e.g. `<<at_1f451b0::MmFees as Deserialize>::__FieldVisitor as Visitor>::visit_bytes`. The role must name exactly one type.
2. **#115 call graph.** From the FDE-bounded call graph of
   [RE-001-node115-fde-component-ownership](../RE-001-node115-fde-component-ownership/README.md) (`ownership.graph`),
   take the nearest functions, callers or callees up to 3 steps away, whose code loads a serde derive string
   (`.data.rel.ro` `&str` resolved through `R_X86_64_RELATIVE`). All of them together must name exactly that type.
   When callers and callees together are ambiguous, the nearest callers alone (up to 3 steps), then the nearest
   callees alone, may name it instead (`depth` column `up N` / `down N`). A window that names a type itself uses
   its own strings.

The owner is the type row of [type-owners.tsv](../RE-001-node115-function-owners/type-owners.tsv), basis `reviewed`
or `file` only. `Mempool` and `ErrDurGuard` stay in foundation (type table rejected in the review of #11362).
Drop glue (`drop_in_place::<Result<T, Error>>`) is not touched here.

## Result

| Verdict | Windows |
| --- | ---: |
| kept: call graph names other or no types | 145 |
| kept: drop glue (owner by drop rule, not by reader) | 35 |
| kept: model role names 0 types | 12 |
| kept: no reviewed owner for ActionDelayer (component:action-wire split) | 3 |
| kept: no reviewed owner for DelayedActionId (component:action-wire split) | 2 |
| kept: no reviewed owner for DeployerState (component:dex-registry split) | 6 |
| kept: no reviewed owner for GasAuction (component:exchange split) | 2 |
| kept: no reviewed owner for Hardfork (component:node-runtime split) | 2 |
| kept: no reviewed owner for MidToSpotOracleEmaTracker (component:risk split) | 4 |
| kept: no reviewed owner for PendingWithdrawals (component:bridge split) | 2 |
| kept: no reviewed owner for Point ( ambiguous) | 5 |
| kept: no reviewed owner for Range ( ambiguous) | 3 |
| kept: no reviewed owner for ReserveLegState (component:exchange split) | 11 |
| kept: no reviewed owner for RetiredSigner (component:staking split) | 2 |
| kept: no reviewed owner for SetUsdcRouting (component:action-wire pattern) | 5 |
| kept: no reviewed owner for TwapHeapKey (component:orderbook split) | 2 |
| kept: no reviewed owner for UserState ( ambiguous) | 31 |
| kept: no reviewed owner for ValidatorL1VoteAction (component:action-wire split) | 6 |
| kept: no reviewed owner for ValueState (component:foundation split) | 6 |
| kept: type table rejected in review | 8 |
| owner verified | 150 |

The 150 verified windows (106,565 bytes) get the label `MessagePack reader of T (0x...)` or
`MessagePack field visitor of T (0x...)` and the owner of T:

| Owner | Windows | Bytes |
| --- | ---: | ---: |
| action-wire | 9 | 2,046 |
| assets | 3 | 621 |
| bridge | 3 | 1,620 |
| dex-registry | 3 | 2,949 |
| exchange | 6 | 1,725 |
| fees | 6 | 1,944 |
| foundation | 25 | 35,241 |
| l1-shared | 9 | 2,292 |
| node-runtime | 17 | 2,934 |
| orderbook | 50 | 49,997 |
| risk | 15 | 4,176 |
| transport | 1 | 201 |
| vaults | 3 | 819 |

The 25 foundation rows are readers of `base` types (`BucketGuard`, `BucketLimits`, `DeterministicEma`,
`LatestValue`, `Time`): they keep their component and get a specific label. The other 125 windows
(71,324 bytes) leave foundation credit.

## Unknowns

- 145 windows reach many derive strings within 3 steps (shared `ContentDeserializer` and `any_num` hubs) or none.
  They need a narrower rule (for example only direct callers through the visitor vtable), not a looser one.
- 92 windows name a type whose owner is `split`, `pattern` or `ambiguous` in the type table (`UserState` 31,
  `ReserveLegState` 11, ...). They stay in foundation until that table is reviewed for those types.
- `ValueState` was `reviewed` when the six `ValueState` reader windows were labelled; b720979696 (review of the
  label disagreements, #11362) made it `split` (foundation 20, consensus 16), so the replay now keeps those six.
  They were already foundation windows, so no component changes; their earlier specific labels stay in the shards.
- The 35 `Result<T, Error>` drop windows follow the drop-glue rule, which is a policy question for the owner table.

## Reproduce

```
python3 research/work-items/RE-001-node115-foundation-reader-caller-owners/verify.py
python3 research/work-items/RE-001-node115-foundation-reader-caller-owners/verify.py --apply
python3 tools/run_tests.py --only tests/test_foundation_reader_caller_owners_115.py
```
The first writes review.tsv and summary.json; the second also relabels the shards. [offline.log](offline.log) holds
the commands and outputs.
