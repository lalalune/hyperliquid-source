# RE-010: caller- and data-backed function inventory of action-dispatch in node #115

- Component: `action-dispatch` (issue #3924). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up action-dispatch, so that `total_function_windows` is a count from rules and not
  a guess?
- Claim status: the set is an observation under the rules below. Owners of A windows are provisional (see Limits).
- Method: the rules and code of [RE-010 action-wire function inventory](../RE-010-node115-action-wire-function-inventory/README.md)
  (itself from the fees, staking and node-runtime inventories), with `ME = "action-dispatch"` and a different seed
  set M. The compared counts read `research/catalogue/byte-coverage.json` as committed. Every number below is in
  [offline.log](offline.log).

## Rules

Functions are the complete `.text` FDEs decoded by [RE-001 function owners](../RE-001-node115-function-owners/README.md).
A caller is a direct call, a RIP-relative address reference, a function that references a `.data.rel.ro` vtable
holding the function, or an indirect call or jump through a `.got` slot whose `R_X86_64_RELATIVE` addend is the
function (rule `got`).

| Set | Rule |
| --- | --- |
| A | Registered window with component `action-dispatch` and no `dependency` tag. |
| B `own-location` | Not registered, and its first-party panic Locations are action-dispatch files (`l1/exchange/handlers/`, `impl_execute_action.rs`). None are found. |
| M `owner-inventory` | Not registered and not proved elsewhere, and either (1) a function of [RE-010 action entry inventory](../RE-010-node115-action-entry-inventory/README.md) (`router-entry`: the three outer and inner routers, the 92 jump-table arms of each followed to wrapper and handler, the outer routers' direct callers and the admission helpers every wrapper of a copy calls), or (2) a row that RE-001 `owners.tsv.gz` marks `proved` for `component:action-dispatch` by a binary rule other than `registered-component`. |
| C | Not registered, no panic Location, and every caller is in A, B, M or C (repeated until nothing is added). |
| open, library (not counted) | As C, but with a vendored-crate Location (library), or with only `/rustc/` Locations or a proved other owner (open). Also `router-caller-elsewhere`: the timed and recording outer-router callers `0x5605ee0` and `0x5601e50`, whose central counterpart `0x2c71250` (block-end action caller, `end_block.rs:194`) is registered under exchange. |

## Result

| Set | Functions | Bytes | Compared (catalogue) |
| --- | ---: | ---: | ---: |
| A registered | 731 | 728,921 | 730 (38 raw-equal), 727,592 B |
| B own-location | 0 | 0 | 0 |
| M owner-inventory | 25 | 74,736 | 0 |
| C private callee | 7 | 11,961 | 0 |
| **Counted** | **763** | **815,618** | **730** |
| library, only action-dispatch callers | 0 | 0 | not counted |
| open, sysroot Locations only | 11 | 33,247 | not counted |
| open, router caller elsewhere | 2 | 32,654 | not counted |

`total_function_windows` for action-dispatch is 763: 38 raw-equal, 692 equal only outside relocation
fields, 0 differing and 33 not compared. Rerun of 2026-12-25 on main `10aff042f7` after a catalogue run (#3929):
the previous count was 767. New counted rows: `0x2c00e90`, `0x2cf9c20`, `0x3c122f0`, `0x4d52900`, `0x54ee690`. No longer counted: `0x2c2cb40`, `0x2c57b00`, `0x2c75620`, `0x36c8a10`, `0x3d29510`, `0x54c6f10`, `0x54c7b10`, `0x55cd180`, `0x55cd510`,
because they are now registered to another component or as a dependency, or are no longer reached only from counted rows.
Registered since the last run, already counted or listed before: `0x2484830`, `0x2befe20`, `0x2bfb830`, `0x2c5f370`, `0x420e150`, `0x44b7020`, `0x469dfb0`, `0x51a5e50`, `0x51a60b0`, `0x5439240`, `0x5439d70`, `0x54cc950`, `0x54ccc20`, `0x59daa80`, `0x59daf10`.

The earlier runs, newest first. The previous count was 767: 37 raw-equal, 673 equal only outside relocations, 0 differing
outside relocations, 57 not compared in the committed catalogue (1 A extent-mismatch row 0x4210fa0, 34 M, 22 C).
`research/progress.json` stores 37 and 673, the compared A counts of this table.

Eleventh refresh of 2026-12-24 (offline.log), on main `ff11645bf7`: 769 + 0 - 2 = 767. Joined A from C (registered as
action-dispatch by others): 0x231aec0, 0x231cae0, 0x231d1c0 (cancel and batch collectors), 0x2c36330, 0x557cfa0,
0x557d3e0 (send-asset prepare triplet), 0x2c5f650 (venue deactivate). Left, registered elsewhere: C 0x44d6400, M
0x44d7210 and open 0x44d69f0 (bridge GOT callees).

Tenth refresh of 2026-12-24 (offline.log), after rebasing the ninth onto main `49fefe179f`: 775 + 1 - 7 = 769.
Joined A from C: 0x54ee070 (timed deposit credit, registered as action-dispatch). Left C, registered elsewhere:
0x2c56a80, 0x2c6e7e0, 0x55cb0a0, 0x55cb3d0, 0x55fefd0, 0x55ff2f0 (exchange, spot-freeze-and-links) and 0x44e67b0
(foundation, vendored ABI encoder). Left the library set: 0x3d9e6a0 (bs58 decode, now registered with a
vendored-crates tag).

Ninth refresh of 2026-12-24 (offline.log): 778 - 3 = 775. Left A: 0x277eab0 (Action drop-glue copy, moved to
action-wire by RE-010-node115-action-dispatch-owner-corrections). Left M: claim_rewards timed and recording handlers
0x54e2920 / 0x54e3030 (registered under assets by RE-004-node115-spot-claim-and-moves, abb30dec11, as the spot reward
claim; the owner table already gave an assets lead from inlined Locations). The central claim_rewards handler
0x2bfb830 (1,514 B) stays in M until its owner is settled with the same evidence.

Eighth refresh of 2026-12-24, on main `f0f08db722` (offline.log): 779 + 0 - 1 = 778. Joined A from C: 0x421e240
(ApproveBuilderFee maxFeeRate reader, registered by foundation-p07 as action-dispatch). Left C: 0x51c1f00 (Action
destructor, 4,179 B, registered under action-wire by 3551548163; drop glue of the action type belongs there).

Seventh refresh of 2026-12-23, on main `a928db3458` (offline.log): 776 + 3 = 779. Joined A from C: 0x36c3030
(delay selector), 0x4210fa0 (pending guard; registered as an extent-mismatch row, so not compared), 0x4ddd750
(display hybrid remove). Joined A from open: 0x25e3c50 (net child groups, 981 B, +1 to the total). New A rows:
dcopies 0x55be990 / 0x55bec50 (694 B each, body of the two-map wrapper 0x2c506f0; callers 0x54ce5a0 / 0x55b2720 and
0x54cd990 / 0x55aca20, the other-router copies of its callers 0x2bf1e90 / 0x2c47660, which are reached only from
action-dispatch handlers such as hip3_deploy 0x29467e0). Left the open set: 0x51d7a30 (sysroot:alloc, registered
elsewhere).

Sixth refresh of 2026-12-23, on main `94668045e8` (offline.log): total unchanged at 776 / 842,243 B. The catalogue now
compares all 697 A windows (was 691; the 6 windows registered after the previous catalogue run are in it), and one
more is raw-equal (35 to 36). No M or C row was registered since the fifth refresh.

Fifth refresh of 2026-12-23, on main `9f2b3525a5` (offline.log): 765 + 11 = 776. The caller rule now follows
`.got` slots: the decoder records `call *[rip+slot]` as a branch to the slot, so callees that #115 calls through the
GOT had no caller before. Eleven C rows joined (12,113 B), each reached only from counted functions:
`0x3becda0`, `0x3c09c90`, `0x3ddbe40`, `0x421e240`, `0x44b7020`, `0x44d6400`, `0x469fe90`, `0x3d29510` (got) and
`0x36c3030`, `0x420e150`, `0x469dfb0` (direct callees of those). Two GOT callees with sysroot Locations only are open,
not counted: `0x36c93c0` (4,584 B) and `0x44d69f0` (2,080 B). `0x44b7020` is the ApproveAgent name parser, called only
through GOT slot `0x64e7fa0` by the three approve-agent entry handlers `0x2cf0c40` / `0x532ef40` / `0x532f3a0` (A);
its only callee `0x44b6f90` (A) is the name trim helper. RE-010 action-wire mapped inventory also lists both as
`action_wire_bracketed_residual` (address bracket only), so the two denominators overlap there; the caller evidence
here puts them in action-dispatch. Owner-table leads of the new C rows: `0x36c3030` / `0x44b7020` action-wire,
`0x3d29510` abci, `0x420e150` exchange, `0x44d6400` bridge (lead rows, not proofs).

Fourth refresh of 2026-12-23, on main `0476249acc` (offline.log): 762 + 3 = 765. Three M router-entry handlers were
registered as action-dispatch by other sessions and moved to A: the agent_send_asset triplet `0x2c33240` / `0x5576c90` /
`0x5576840` (1,102 B each). Three windows registered as action-dispatch joined A as new rows: `0x2c506f0` (694 B,
two-map argument wrapper) and the differing-callee copies `0x55883a0` / `0x5588670` (705 B each, body of
`0x2a88380`; their only catalogued callers are the action-dispatch cdeposit wrappers `0x55fbc70` / `0x55fbfe0`).
Compared A grew from 690 to 691.

Third refresh of 2026-12-23, on main `e0d932db31` (offline.log): total unchanged at 762. Four M router-entry handlers
were registered as action-dispatch by other sessions and moved to A: spot_user `0x2ceb570` (901 B) and the cwithdraw
entry triplet `0x2c697a0` / `0x55f52d0` / `0x55f56a0` (970 / 970 / 1,099 B). Compared A grew from 679 to 690.

Second refresh of 2026-12-23, on main `0a2fc38cce` (offline.log): 760 + 3 - 1 = 762. Joined A (registered as
action-dispatch by other sessions): `0x277eab0` (4,160 B, differing-callee copy), `0x3d4f490` (239 B, ApproveAgent
valid_until millis parser) and `0x41d5c40` (100 B, order-batch weight). Left A: `0x2d55d30` (314 B), whose
differing-callee copy window is now registered under dex-registry. The sysroot-only open row `0x231eb90` (913 B) was
registered elsewhere and left the open set. One already-compared A window is no longer in the catalogue compared
set (680 to 679 compared, 646 to 645 normalized).

Earlier refresh of 2026-12-23 (offline.log): since the first run (761 functions), 8 M and C functions were registered as
action-dispatch (validator_l1_vote `0x285c300` / `0x50a4f80` / `0x50a53b0`, the cdeposit rate gates `0x55fbc70` /
`0x55fbfe0` and the three 768 B steps above), `0x4200d90` (249 B, registered as action-dispatch, not a row before)
joined A, and the two 507 B C rows `0x1d73960` and `0x5258e50` were registered as
`serde_json from_trait::<Option<MultiSigSigners>>` with dependency `vendored-crates`, so they left the counted set
(761 + 1 - 2 = 760).

- All 40 M rows are `router-entry` handlers and wrappers, among them the handler triplets that issue 3924 lists
  (gov_propose, agent_send_asset, validator_l1_vote, evm_raw_tx, set_global, spot_user, cwithdraw, claim_rewards,
  net_child_vault_positions, liquidate, trailing_stop_order, reassess_fees, spot_deploy, send_to_evm_with_data,
  create_sub_account, hip3_deploy). checks.py prints where each issue start sits.
- 23 router-entry functions (21,148 B) are registered under another owner (action-wire 9, exchange 5, dependency
  tags 8, staking 1, dex-registry 1). They are not counted here.
- The issue leads `0x55b2720`, `0x2c71eb0`, `0x2962aa0`, `0x296e2b0`, `0x2a2ffe0` are not reached from the
  action-dispatch set at all. `0x5605ee0` is `open router-caller-elsewhere`.

## Registry fix in the same change

`node115-fp-action-dispatch-timed-stream-caller-5863ab0` carried `dependency: rust-alloc`. Its compared body is
built from the first-party source of [RE-010 stream action caller](../RE-010-node115-stream-action-caller/README.md)
by [callers-and-handler-twins-wave3](../RE-010-node115-callers-and-handler-twins-wave3/verify.py), the same source
as the untagged central copy `0x27048a0` (1,455 B each). The owner table's `proved sysroot:alloc` row for it uses
rule `registered-symbol` with evidence `registry`, so it only repeats the tag. The tag is removed; the window is
in A.

## Limits

- 42 A windows (23,327 B) have another owner or none in `owners.tsv.gz`, almost all `lead` rows (abci 14,
  exchange 10, indexmap 3, serde_core 2, ...). checks.py lists them. These are review items, not proofs.
- Lead resolved: `0x59227c0` and `0x4d8e0a0` (owner table `lead crate:serde_core`) are first-party value
  serializers, not serde_core bodies. [leads.py](leads.py) shows each has no direct call and exactly one tail jump,
  from a `serde_core::SerializeMap::serialize_entry` instance (`0x507ac50`, `0x5086930`, foundation
  vendored-crates), and each of those has exactly one caller: `0x54834d0` (ActionDispatchResult serialize, A) and
  `0x59227c0`. `0x59227c0` references `status`/`ok`/`err`/`response`; `0x4d8e0a0` is an adjacently tagged
  enum (`type`/`data`, jump table). Both stay in A.
- C rows are counted because every caller is counted and they carry no Location; some are owner-table leads of
  another component. A registration elsewhere moves them out: between the first run and this one, `0x560b9f0`,
  `0x560c770` and `0x5b743c0` (C) and `0x4ef4150` (library) were registered under another owner and dropped out.
- The 17 `open` sysroot-only rows (for example `0x22def80`, `0x5ae6250`) are generic std/alloc instances that
  only action-dispatch calls. They are not counted and are not first-party credit.
- Each start is in exactly one set, so nothing is counted twice.

## Checks

[verify.py](verify.py) checks the table against the binary only: every row is a complete FDE, every M row is a seed
row, every C row has no Location and only counted callers, and the totals equal `summary.json`. Negative controls:
dropping the M row that a C row is called from breaks the caller rule, and moving one C start by 4 bytes is rejected.
Both hold. [checks.py](checks.py) prints where each issue 3924 start sits, the A windows the owner table assigns
elsewhere, and the router-entry functions registered under another owner.

Reproduce (from the repository root): `python3 research/work-items/RE-010-node115-action-dispatch-function-inventory/inventory.py`,
then `verify.py` and `checks.py`; test `tests/test_action_dispatch_function_inventory_115.py`.
