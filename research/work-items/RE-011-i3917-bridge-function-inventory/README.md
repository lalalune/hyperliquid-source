# RE-011: caller- and data-backed function inventory of bridge in node #115

- Component: `bridge` (issue #3917). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up bridge, so that `total_function_windows` is a count from rules and not a guess?
- Claim status: the set is an observation under the rules below. It is a lower bound (see Limits).
- Method: the rules and code of [RE-004 fees function inventory](../RE-004-node115-fees-function-inventory/README.md)
  (itself from [RE-012 node-runtime](../RE-012-node115-node-runtime-function-inventory/README.md)), with
  `ME = "bridge"`, a bridge seed set M from the owners table, one new set E, and GOT calls counted as callers.

## Rules

Functions are the 135,313 complete `.text` FDEs decoded by
[RE-001 function owners](../RE-001-node115-function-owners/README.md). A caller is a direct call, a RIP-relative
address reference, a function that references a `.data.rel.ro` vtable holding the function, or (new here) a
`call`/`jmp`/load through a `.got` slot whose `R_X86_64_RELATIVE` addend is the function.

| Set | Rule |
| --- | --- |
| A | Registered window with component `bridge` and no `dependency` tag. |
| B `own-location` (and the majority/upward variants) | Not registered. Its first-party panic Locations are bridge files (upward: the others are `foundation`, `serialization` or `constants`). |
| M `owner-inventory` | Not registered, and `owners.tsv.gz` proves it `component:bridge` by its own serde type name (`own-type`) or its own panic Location (`own-location`). |
| E `dispatch-entry` | Not registered, not proved elsewhere, no first-party Location of another component; every caller is a registered `action-dispatch` window, and it calls an A, B or M row. |
| C | Not registered, no panic Location, and every caller is in A, B, M, E or C (repeated until nothing is added). |
| library, open (not counted) | As C, but with a vendored-crate Location (library), or with only `/rustc/` Locations or a proved other owner (open). |

Why GOT callers: the bridge action handlers `0x44d6400`, `0x44d69f0` and `0x44d7210` have no direct, LEA or vtable
caller. Each is reached only by `call [rip+.got]` from six action-dispatch functions (slots `0x64e6a30`,
`0x64e6d50`, `0x64e6a70`). The shared `Features.callers` of RE-001 does not follow `.got` slots, so without this
they had no caller at all. E exists because their callers belong to action-dispatch, which rule C cannot admit.

[inventory.py](inventory.py) applies the rules, [inventory.tsv](inventory.tsv) lists every row with the owners-table
verdict, and [summary.json](summary.json) holds the totals.

## Result

| Set | Functions | Bytes | Compared (catalogue) |
| --- | ---: | ---: | ---: |
| A registered | 333 | 363,997 | 333 (129 raw-equal) |
| B own-location | 2 | 5,018 | 0 |
| E dispatch-entry | 3 | 4,332 | 0 |
| C private callee | 2 | 3,672 | 0 |
| **Counted** | **340** | **377,019** | **333** |
| library, only bridge callers | 3 | 4,250 | not counted |
| open | 0 | 0 | not counted |

`total_function_windows` for bridge is 340 in `research/progress.json`; `raw_equal_bodies` 129 and
`normalized_only_bodies` 204 are the compared A rows. 7 functions (13,022 B) are not compared:

- B: the statistics pair `0x5afedf0`, `0x5aff7c0` (2,509 B each).
- E: `0x44d6400` (636 B), `0x44d69f0` (2,080 B), `0x44d7210` (1,616 B).
- C: `0x368a570` (1,884 B, called by `0x44d7f10`) and `0x53758a0` (1,788 B, called by the statistics pair).

Changes in this rerun besides those two: `0x29209a0` (687 B) joins A after its owner move from action-wire
(RE-001 function owners, `bridge_moves.py`), the three `VoteEthDepositAction` expecting bodies leave A for action-wire,
`0x3d3a240` (287 B) joins A, and `0x2867660` (199 B) left for vaults.

The compared counts read `research/catalogue/byte-coverage.json` after a local `make catalogue` on the commit in
[offline.log](offline.log); the committed catalogue is regenerated on main by the central job.

## Checks that do not use the rules

[verify.py](verify.py) checks the table against the binary only: every row is a complete FDE, every B row fits its
Location rule, every M row is a seed, every E row has callers, no other-component Location and a counted callee,
every C row has no Location and only counted callers, and the totals equal summary.json. Negative controls: dropping
the seed a C row is called from, and moving a C start by 4 bytes, are both rejected.

[checks.py](checks.py) uses the registry and earlier packets:

- Every caller of the three E rows is a registered action-dispatch window.
- The 365 rows of [RE-011 bridge mapped inventory](../RE-011-node115-bridge-mapped-inventory/README.md): 209 are A
  here; 61 are registered under bridge with a dependency tag; 59 are registered under other components; 13 (21,500 B)
  are bridge leads in owners.tsv that no rule here admits; the others are proved or led elsewhere (for example the
  tracker inserts `0x368c5b0` and `0x368d380`, proved `l1-shared` by the Location `l1/src/raw_signature_tracker.rs:231`).
- Every open function of issue #3917, and where it is now.
- 33 A windows (13,333 B) have another owner in owners.tsv: 16 are small drops and searches that owners.tsv gives to
  `sysroot:core`/`sysroot:alloc` by its copy or drop-slot rule, the rest are leads. They stay counted, as in RE-004.

## Owner fix made with this packet

`0x1f33910` (5,115 B), the JSON reader of `spot_evm::SendToEvmData`, was registered under bridge. owners.tsv proves it
evm by own type and [RE-011 evm function ownership](../RE-011-node115-evm-function-ownership/README.md) lists it
evm/intrinsic. It was moved to evm in c3b9a57ab7 (row in `RE-001-node115-function-owners/moved-windows.tsv`), before
this inventory was taken.

`0x422e0f0` (387 B, the stake quorum predicate `2 * total < 3 * voted`) was registered under bridge with the label
`has_bridge_quorum`. Its only caller (direct, address or GOT) is `0x36c7f70`, which owners.tsv proves staking by its own
Location `l1/src/staking.rs:185`; [RE-008 staking jailing](../RE-008-node115-staking-jailing/README.md) and
[RE-001 staking row comparison](../RE-001-node115-staking-row-comparison/README.md) treat it as that function's
weight comparison. It has no Location of its own, so the evidence is the caller rule (weak, see RE-001 function owners)
and the staking packets. It is moved to staking with this packet (row in `moved-windows.tsv`); its private callee
`0x4351520` (418 B) then leaves this inventory too.

Rerun on main after `b7c336cb98` (action-wire lead): that commit moved 20 registered bridge windows to action-wire, the
struct and field visitors of the bridge action payloads (`ValidatorSignWithdrawalAction`, `VoteEthFinalizedWithdrawalAction`
and their copies, 492/478/233/210 B shapes at `0x288ddf0..0x288eb39`, `0x4465b00..0x4466882`, `0x535d140..0x535d402`,
`0x58dc000..0x58dc2c2`). Action payload formats belong to #3912, so this inventory accepts the move: A drops from 341 to
321 (all 20 were raw-equal), the count from 351 to 331.

Rerun on main after `dd3abecebb`: three windows registered by other sessions join A, all relocation-qualified
(not raw-equal) and owned by bridge: the second JSON Bridge2 reader `0x40b5b20` (16,812 B, M row before,
RE-010-i3917-bridge2-json-reader), the `bridge_events::Event` JSON writer `0x51cbc40` (3,870 B, new row,
RE-010-i3917-bridge-event-writer) and the `FinishedDeposit` MessagePack writer `0x5afdf40` (403 B, new row, f8b026d776;
serde_derive code for a bridge type). Count 329 -> 331, compared 321 -> 324; no M rows remain.

Rerun on main after `b70aa888e7` (bridge-lead): nine windows registered by other sessions join A and none of the 7 uncompared
rows changes. Count 331 -> 340, compared 324 -> 333 (raw-equal 128 -> 129). New A rows: `0x154ad50` (589 B, cached address lookup)
and `0x3675e90` (1,273 B, ValidatorSet::to_update), both open rows before (agy-bridge-batch1); `0x51fd0d0` (6,301 B,
Recorders::finish_block, RE-010-i3917-block-event-drain); copies `0x517feb0` (328 B, dcopy) and `0x51b4620` (242 B, xcopy);
and four MessagePack sequence writers of RE-002-node115-state-sequence-writers (#3929): `0x413b390` (1,445 B), `0x529b7a0`
(1,556 B, a library row before), `0x5305ca0` and `0x53067a0` (1,470 B each). That packet gives each writer the component
of its sibling writers and no dependency tag, while the element writer `0x41abee0` of this lane carries `vendored-crates`;
the four are counted as the registry states, and the tag question is open (reviewer note, not changed here).
`0x51d53b0` (739 B) left the open set: it is now registered `bridge` with dependency `rust-alloc` (std BTreeMap removal).
The constructor `0x3f0e380` and wrapper `0x3f0e460` (moved to l1-shared in `b70aa888e7`) were never counted here.

## Limits

- A lower bound. Functions without a Location, own type or caller path to a seed are not found. The 13 old-inventory
  leads above and the 17 library rows called only by bridge are not counted.
- E rests on the registry owner of the callers (action-dispatch) and on calling a bridge row; it is an inference that a
  handler called only by the dispatcher and calling bridge code is bridge code. Without E the count is 328.
- The owners of A windows are the registry's; owners.tsv is the 2026-12-17 snapshot.
- GOT callers are counted only in this packet; the shared RE-001 decoder is unchanged.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-function-inventory/inventory.py --write
python3 research/work-items/RE-011-i3917-bridge-function-inventory/verify.py
python3 research/work-items/RE-011-i3917-bridge-function-inventory/checks.py
python3 tools/run_tests.py --only tests/test_bridge_function_inventory_115.py
```
