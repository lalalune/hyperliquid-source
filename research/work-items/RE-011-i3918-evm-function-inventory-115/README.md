# RE-011: caller- and data-backed function inventory of evm in node #115

- Component: `evm` (issue #3918). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up evm, so that `total_function_windows` is a count from rules and not a guess?
- Claim status: the set is an observation under the rules below. Owners of A windows and of M and V rows are
  provisional (see "Limits").
- Method: the rules and code of
  [RE-008 staking function inventory](../RE-008-i3928-staking-function-inventory-115/README.md) (which follow
  [RE-012 node-runtime function inventory](../RE-012-node115-node-runtime-function-inventory/README.md)), with
  `ME = "evm"` and two seed sets, M and V. Built at commit 174a773c67; the compared counts read
  `research/catalogue/byte-coverage.json` as committed in 567260a37e.

## Rules

Functions are the 135,313 complete `.text` FDEs, decoded by
[RE-001 function owners](../RE-001-node115-function-owners/README.md). A caller is a direct call, a
RIP-relative address reference, or a function that references a `.data.rel.ro` vtable holding the function.

| Set | Rule |
| --- | --- |
| A | Registered window with component `evm` and no `dependency` tag. |
| B `own-location` / `-travelling` / `-majority` / `-upward` | Not registered. Its first-party panic Locations are evm files (rules as in the node-runtime packet). |
| M `mapped-closure` | Not registered and not proved elsewhere by `owners.tsv.gz`: an `evm_owned` row of [RE-011 evm mapped inventory](../RE-011-node115-evm-mapped-inventory/README.md) whose sources include a closure rule, the read-precompile table cluster, or the `hyperevm_exec` / `evmdb_adapter` boundary. |
| V `ownership-verdict` | Not registered: status `evm` in [RE-011 evm function ownership](../RE-011-node115-evm-function-ownership/verdicts.tsv), each with its anchors (sole caller, GOT slot reader, own type or own string). |
| P `owners-proved` | Not registered: proved `component:evm` in `owners.tsv.gz` (no rows beyond V at this commit). |
| C | Not registered, no panic Location, and every caller is in A, B, M, V, P or C (repeated until nothing is added). |
| library, open (not counted) | As C, but with a vendored-crate Location (library), or with only `/rustc/` Locations or a proved other owner (open); and unregistered functions whose Locations are mixed across components (open, `location-minority`). |

Mapped-inventory rows whose only source is `src_cited` are not seeds. Most of them (`0x22d9070`, `0x29837a0`,
`0x29a1290`, `0x2977910`, `0x2993bd0`, `0x2994990` and others) are revm interpreter and handler code
monomorphized over the node database and cited only by the revm model crates under `src/node115-*`. Their owner
(evm or a revm dependency) is open in the same way as the execute-and-commit loop `0x433e7a0` (ownership pass 5d).

## Result

| Set | Functions | Bytes | Compared (catalogue) |
| --- | ---: | ---: | ---: |
| A registered | 564 | 906,483 | 561 (165 raw-equal), 900,621 B |
| B own-location-travelling | 1 | 12,999 | 0 |
| M mapped-closure | 15 | 43,865 | 0 |
| V ownership-verdict | 30 | 160,476 | 0 |
| C private-callee | 30 | 22,452 | 0 |
| **Counted** | **640** | **1,146,275** | **561 (165 raw-equal), 900,621 B** |
| library, only evm callers | 17 | 32,177 | 0 |
| open, mixed Locations | 5 | 68,871 | 0 |
| open, only evm callers | 7 | 6,416 | 0 |

`total_function_windows` for evm is 640. The B row is the block builder `0x29a6b90` (its only first-party
Locations are `l1/src/evm` ones, one of them travelling). M holds the 12 open read-precompile handlers
(`0x38e06a0` to `0x38e93e0`), the CoreWriter parser `0x38bf120`, the block-environment function `0x433dc40` and
the system-contract installer `0x434bda0`. V holds 30 functions, among them the transaction conversion
`0x176d6c0`, the checkpoint functions `0x38c2a40` and `0x38c3240`, the database reads `0x433bcf0`, `0x43c89a0`
and `0x43c8b20`, and eleven serde readers over the evm types `HyperEvm` and `EvmState` (own-type rule).
3 A windows (5,862 B) have no compared body: the LtHash stores `0x3d48af0`, `0x3d49270` and `0x3d49a60`,
registered as extent-mismatch candidates (Rust 1,812 to 2,165 B against native 1,916 to 2,021 B).

## Checks

[verify.py](verify.py) checks the table against the binary and the seed packets only: every row is a complete
FDE, every B row fits its Location rule, every M row is a strong-source row of the mapped inventory, every V row
has an evm verdict, every C row has no Location and only counted callers, and the totals equal `summary.json`.
Negative controls: removing one seed that calls a C row breaks the caller rule of that C row, and moving one C
start by 4 bytes is rejected. Both hold.

[checks.py](checks.py) compares with the mapped inventory and the owners table:

- Of the 1,130 `evm_owned` mapped-inventory rows, 271 are counted (254 A, 1 B, 15 M, 1 V) and 5 are open.
  854 are absent: 822 cite a registered evm window as a source (one of them also `src_cited`); those windows are no longer
  first-party evm windows on this main (moved to a dependency tag or another component). 26 are `src_cited`-only rows
  (see above), 5 are reth or revm fork-boundary rows and 1 is a `read_precompile_cluster` row (counts in offline.log).
- 112 A windows (97,701 B) have an owners-table owner other than evm: 59 crate leads (54,602 B; probably
  generic serde or alloy instantiations over evm types that may need a `dependency` tag), 25 other-component
  leads (29,365 B), 23 unknown (11,097 B), 3 proved crate rows (2,062 B) and 2 sysroot leads (575 B). The 3 proved
  rows are the TxEip2930/4844/7702 wire serializers 0x44ed9b0, 0x44ee450 and 0x44eeb50: owners.tsv took their owner
  from the alloy_consensus symbol of the reference build they were matched with, but the derive of the first-party
  mirror types gives the same body, the binary holds `struct TxEip2930Wire`, `TxEip4844Wire` and `TxEip7702Wire`
  and no `struct TxEip2930`, and their caller 0x44f18f0 serializes `TransactionSignedWire` (RE-001 moved-windows.tsv).
  If all 112 moved out, the count would be 528.

All commands and outputs are in [offline.log](offline.log).


## Ownership pass 6 (2026-12-23)

21 windows registered under evm serve types that evm does not own and move out (RE-001
[moved-windows.tsv](../RE-001-node115-function-owners/moved-windows.tsv)); bytes and evidence are unchanged.
[owner-pass6.log](owner-pass6.log) is the output of [callers.py](callers.py) (caller tree to depth 4, labels as
registered after the move). No caller in any of the 21 trees is an evm window.

- To assets, 17 windows (32,209 B), type EvmContract (token address and extra wei decimals). Its rmp writers are
  already assets (RE-004 token-info writers, 0x2928290 and copies). Its JSON readers 0x1f32ee0 and 0x403b210 are
  reached from the assets TokenInfo decoders 0x1ead490 and 0x4109400 and from L1Map<Token, EvmContract>; its rmp
  readers 0x1a1f5a0, 0x31f74a0 and 0x4947ff0 from L1Map rows under the risk SpotClearinghouse reader 0x197a6c0;
  the JSON writers 0x29283d0, 0x3c45c00 and 0x5a2a4b0 from the assets SpotMeta writer 0x2925f90 and the exchange
  compact writer 0x2a8b400. Also the three visit_seq bodies, three raw field selectors and three
  Visitor::expecting(struct EvmContract) copies (label prefix evm changed to assets).
- To orderbook, 4 windows (15,477 B), type PriorityGasPaid: the JSON writer 0x2bae7a0 (called only through the
  orderbook PriorityRateTracker writer 0x2baeb50) and the rmp reader 0x1b3cc20 with its copies 0x3094130 (dcopy)
  and 0x4b1e100 (xcopy), reached through the exchange PriorityTracker reader 0x19271c0. The container type is
  split between orderbook (4 writers) and exchange (1 reader) in the registry; the windows follow the writers.

## Limits

- Not counted because no rule admits them: the block builders `0x2c71eb0`, `0x5486720`, `0x54897e0`,
  `0x5601e50` and `0x5605ee0` (mixed assets, exchange, foundation and evm Locations; the issue lists them as evm
  work), the revm generic code above, and the execute-and-commit loop `0x433e7a0`. Each would raise the count
  by one once its owner is settled.
- Not searched: evm code inlined completely into another component function, and evm functions without a
  Location that are called from outside the set. Both would raise the count.
- M and V follow earlier evidence packets. A, and therefore the total, follows the registry at the commit
  above. Rerun `inventory.py --write` after owner moves.
