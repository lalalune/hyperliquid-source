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
  `ME = "evm"` and two seed sets, M and V. Built at commit e2d6621f91; the compared counts read
  `research/catalogue/byte-coverage.json` as committed in 9ec0e185e3.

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
| A registered | 585 | 954,169 | 579 (171 raw-equal), 946,245 B |
| B own-location-travelling | 1 | 12,999 | 0 |
| M mapped-closure | 15 | 43,865 | 0 |
| V ownership-verdict | 30 | 160,476 | 0 |
| C private-callee | 30 | 22,452 | 0 |
| **Counted** | **661** | **1,193,961** | **579 (171 raw-equal), 946,245 B** |
| library, only evm callers | 17 | 32,177 | 0 |
| open, mixed Locations | 5 | 68,871 | 0 |
| open, only evm callers | 7 | 6,416 | 0 |

`total_function_windows` for evm is 661. The B row is the block builder `0x29a6b90` (its only first-party
Locations are `l1/src/evm` ones, one of them travelling). M holds the 12 open read-precompile handlers
(`0x38e06a0` to `0x38e93e0`), the CoreWriter parser `0x38bf120`, the block-environment function `0x433dc40` and
the system-contract installer `0x434bda0`. V holds 37 functions, among them the transaction conversion
`0x176d6c0`, the checkpoint functions `0x38c2a40` and `0x38c3240`, the database reads `0x433bcf0`, `0x43c89a0`
and `0x43c8b20`, and eleven serde readers over the evm types `HyperEvm` and `EvmState` (own-type rule).
11 A windows (10,059 B) have no compared body in the catalogue at the commit above: `0x29ede50`, the 9 LtHash
windows moved from abci by ownership pass 5 (not under evm in that catalogue), and `0x518d140`, registered
after the catalogue was regenerated.

## Checks

[verify.py](verify.py) checks the table against the binary and the seed packets only: every row is a complete
FDE, every B row fits its Location rule, every M row is a strong-source row of the mapped inventory, every V row
has an evm verdict, every C row has no Location and only counted callers, and the totals equal `summary.json`.
Negative controls: removing one seed that calls a C row breaks the caller rule of that C row, and moving one C
start by 4 bytes is rejected. Both hold.

[checks.py](checks.py) compares with the mapped inventory and the owners table:

- Of the 1,130 `evm_owned` mapped-inventory rows, 284 are counted (265 A, 1 B, 1 C, 15 M, 2 V) and 5 are open.
  841 are absent: 809 were registered evm windows when the mapped inventory was written and are no longer
  first-party evm windows on this main (moved to a dependency tag or another component); 25 are `src_cited`-only rows (see above) and 5 are reth or revm fork-boundary rows.
- 118 A windows (114,342 B) have an owners-table owner other than evm: 65 crate leads (71,243 B; probably
  generic serde or alloy instantiations over evm types that may need a `dependency` tag), 25 other-component
  leads (29,365 B), 23 unknown (11,097 B), 3 proved crate rows (2,062 B) and 2 sysroot leads (575 B). The 3 proved
  rows are the TxEip2930/4844/7702 wire serializers 0x44ed9b0, 0x44ee450 and 0x44eeb50: owners.tsv took their owner
  from the alloy_consensus symbol of the reference build they were matched with, but the derive of the first-party
  mirror types gives the same body, the binary holds `struct TxEip2930Wire`, `TxEip4844Wire` and `TxEip7702Wire`
  and no `struct TxEip2930`, and their caller 0x44f18f0 serializes `TransactionSignedWire` (RE-001 moved-windows.tsv).
  If all 118 moved out, the count would be 543.

All commands and outputs are in [offline.log](offline.log).

## Limits

- Not counted because no rule admits them: the block builders `0x2c71eb0`, `0x5486720`, `0x54897e0`,
  `0x5601e50` and `0x5605ee0` (mixed assets, exchange, foundation and evm Locations; the issue lists them as evm
  work), the revm generic code above, and the execute-and-commit loop `0x433e7a0`. Each would raise the count
  by one once its owner is settled.
- Not searched: evm code inlined completely into another component function, and evm functions without a
  Location that are called from outside the set. Both would raise the count.
- M and V follow earlier evidence packets. A, and therefore the total, follows the registry at the commit
  above. Rerun `inventory.py --write` after owner moves.
