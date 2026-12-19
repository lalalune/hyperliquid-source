# RE-012: caller- and data-backed function inventory of node-runtime in node #115

- Component: `node-runtime` (issue #3927). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up node-runtime, so that `total_function_windows` is a count from rules
  and not a guess?
- Claim status: the set is an observation under the rules below. Membership of C rows and the owner of
  registered windows are provisional (see "Limits").

## Rules

Functions are the 135,313 complete `.text` FDEs, decoded by
[RE-001 function owners](../RE-001-node115-function-owners/README.md) (`decode.py`, `features.py`). A
caller of a function is a direct call, a RIP-relative address reference, or a function that references a
`.data.rel.ro` vtable holding it (drop slot or method).

| Set | Rule |
| --- | --- |
| A | Registered window with component `node-runtime` and no `dependency` tag. The registered owner is kept. |
| B `own-location` | Not registered. Its only non-travelling first-party panic Locations are `node/src/` files of node-runtime (`node/src/consensus/` is consensus). |
| B `own-location-majority` | Not registered. More node-runtime Locations than of any other first-party component. |
| B `own-location-upward` | Not registered. node-runtime Locations, and the other Locations are all `base/` (foundation) or `net_utils/` (transport). Those crates cannot depend on `node`, so code from `node/src` can only reach a function compiled in `node`. |
| C | Not registered, no panic Location at all, and every caller is in A, B or C (repeated until nothing is added). A-windows that the owners table proves belong to someone else do not admit callees. |
| library (not counted) | As C, but with a Location of a vendored or forked crate. |
| open (not counted) | As C, but with only `/rustc/` library Locations (for example the 40,220-byte `0x55ea030`, a derived `Clone` with `btree/map.rs` `clone_subtree` that `node.rs:608` uses to copy ABCI state: the type is not node-runtime's), or a proved other owner in `owners.tsv.gz`. |

[inventory.py](inventory.py) applies the rules; [inventory.tsv](inventory.tsv) lists every row with its rule,
note, and the owners-table verdict for comparison.

## Result

| Set | Functions | Bytes | Compared |
| --- | ---: | ---: | ---: |
| A registered | 743 | 432,219 | 741 (169 raw-equal) |
| B own-location | 41 | 203,751 | 0 |
| B own-location-majority | 15 | 228,510 | 0 |
| B own-location-upward | 11 | 51,946 | 0 |
| C private callee | 200 | 107,594 | 0 |
| **Counted** | **1,010** | **1,024,020** | **741** |
| library, only node-runtime callers | 26 | 27,381 | not counted |
| open | 30 | 65,693 | not counted |

`total_function_windows` for node-runtime is 1,010. 741 are compared (426,770 B): 169 raw-equal and 572 equal
outside relocation fields. 269 functions (597,250 B) are not compared; 67 of them (484,207 B) hold node/src
Locations. The two A windows without credit are the listener bind polls `0x2a64130` and `0x2b905a0`, whose
registered rebuild has the wrong size.

## Checks that do not use the rules

[verify.py](verify.py) checks the table against the binary only (not the registry, so later registrations do not
change its verdict): every row is a complete FDE, every B row fits its Location rule, every C row has no Location
and only counted callers, and the totals equal `summary.json`. Negative controls: removing one B seed breaks the
caller rule of some C row, and moving one C start by 4 bytes is rejected. [checks.py](checks.py):

- 98 of the 99 functions of the Location closure
  ([RE-012 closure](../RE-012-node115-node-runtime-closure/README.md)) are in A or B. The other one,
  `0x564a680` (101 B, `hl_node.rs`), is registered under abci and stays there.
- 146 A windows (53,346 B) are proved by the owners table to be something else: 92 `core` copies and 31 drop
  slots (`sysroot:core`), 23 copies of foundation windows. They are counted here because they are registered
  under node-runtime; their owner is the next review item (they likely need a `dependency` tag or another
  component). If all move out, the denominator becomes 864.

All commands and outputs are in [offline.log](offline.log).

## Limits

- Not searched: node-runtime code inlined completely into another component's function, and node-runtime
  functions without a Location that are called from outside the set (shared helpers). Both would raise the count.
- C admits generic instantiations over other components' types when only node-runtime calls them and they carry
  no Location. The owners table gives 12 C rows (9,120 B) a `callers-first-party` lead to another component and
  17 (12,832 B) an inventory lead elsewhere; 6 (3,054 B) have no owner there.
- A, and therefore the total, follows the registry at the commit in offline.log. Rerun `inventory.py --write`
  after owner moves.
