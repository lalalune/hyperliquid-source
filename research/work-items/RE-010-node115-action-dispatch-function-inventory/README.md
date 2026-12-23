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
A caller is a direct call, a RIP-relative address reference, or a function that references a `.data.rel.ro` vtable
holding the function.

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
| A registered | 676 | 676,788 | 675: 33 raw-equal, 642 equal outside relocations |
| B own-location | 0 | 0 | 0 |
| M owner-inventory | 49 | 111,452 | 0 |
| C private callee | 36 | 36,366 | 0 |
| **Counted** | **761** | **824,606** | **675** |
| library, only action-dispatch callers | 2 | 1,544 | not counted |
| open, sysroot Locations only | 17 | 33,954 | not counted |
| open, router caller elsewhere | 2 | 32,654 | not counted |

`total_function_windows` for action-dispatch is 761: 33 raw-equal, 642 equal only outside relocations, 0 differing
outside relocations, 86 not compared in the committed catalogue (49 M, 36 C, and the journal writer `0x51fcd30`,
registered by ca0eaa1511 as relocation-qualified but not yet in `research/catalogue/byte-coverage.json`; its only
new private callee is `0x51c1f00`, 4,179 B). `research/progress.json` stores 33 and 642 by the rule of
450df4700d (catalogue windows without a dependency tag: raw-equal, and relocation-qualified but not raw-equal).

- All 49 M rows are `router-entry` handlers and wrappers, among them the handler triplets that issue 3924 lists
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

- 40 A windows (22,161 B) have another owner or none in `owners.tsv.gz`, almost all `lead` rows (abci 14,
  exchange 10, indexmap 3, serde_core 2, ...). checks.py lists them. These are review items, not proofs.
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
