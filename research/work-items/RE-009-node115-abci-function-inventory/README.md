# RE-009: caller- and data-backed function inventory of abci in node #115

- Component: `abci` (issue #3923). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up abci, so that `total_function_windows` is a count from rules and not a guess?
- Claim status: the set is an observation under the rules below. Owners of A windows are provisional (see Limits).
- Method: the rules and code of
  [RE-012 node-runtime function inventory](../RE-012-node115-node-runtime-function-inventory/README.md) as reused by
  [RE-008 staking function inventory](../RE-008-i3928-staking-function-inventory-115/README.md), with `ME = "abci"`.
  The seed set M differs: here it is the unregistered functions that `owners.tsv.gz` proves to be abci. Built at
  commit 56c66e7107; the compared counts read `research/catalogue/byte-coverage.json` as committed in 7bcdb5940c.

## Rules

Functions are the 135,313 complete `.text` FDEs decoded by
[RE-001 function owners](../RE-001-node115-function-owners/README.md). A caller is a direct call, a RIP-relative
address reference, or a function that references a `.data.rel.ro` vtable holding the function.

| Set | Rule |
| --- | --- |
| A | Registered window with component `abci` and no `dependency` tag. |
| B `own-location` | Not registered. Its only non-travelling first-party panic Locations are abci files. |
| B `own-location-majority` | Not registered. More abci Locations than of any other component. |
| M `owners-proved` | Not registered, not B, and `owners.tsv.gz` class `proved` with owner `component:abci`. |
| C | Not registered, no panic Location, and every caller is in A, B, M or C (repeated until nothing is added). |
| library, open (not counted) | As C, but with a vendored-crate Location (library), or with only `/rustc/` Locations or a proved other owner (open); or Locations where abci is a minority (open). |

M replaces the staking packet's mapped-closure seed. The older abci mapped inventory used a neighbour rule that named
the right owner in 78 of 195 checked cases, so it is not used as a seed.

## Result

| Set | Functions | Bytes | Compared (catalogue) |
| --- | ---: | ---: | ---: |
| A registered | 2,311 | 861,911 | 2,310 (529 raw-equal), 861,077 B |
| B own-location | 8 | 16,438 | 0 |
| B own-location-majority | 3 | 20,602 | 0 |
| M owners-proved | 8 | 46,833 | 0 |
| C private callee | 64 | 75,403 | 0 |
| **Counted** | **2,394** | **1,021,187** | **2,310** |
| library, only abci callers | 99 | 304,111 | not counted |
| open, only abci callers | 21 | 40,985 | not counted |
| open, abci Location minority | 5 | 34,178 | not counted |

`total_function_windows` for abci is 2,394 (in `research/progress.json`).

- B own-location: `0x22ec9b0`, `0x27606d0`, `0x2760bc0` (tracker_record_vote), `0x38c40f0` (archive step),
  `0x54848e0`, `0x54851a0`, `0x5afa7f0`, `0x5afadd0`.
- B own-location-majority: the apply_block functions `0x2d23610`, `0x5a04e40`, `0x5a06600` (8 abci Locations, one
  exchange or foundation Location).
- M: the HashSignatureTracker readers `0x1ef3000`, `0x1f8c2f0` (9,838 B), `0x4000c30`, `0x40fd150` (9,410 B),
  `0x2ff1ad0`, `0x2ff22a0` (1,990 B) and the AbciStateDe JSON readers `0x1f3d760`, `0x404c260`.
- Open, location minority: `0x2ae41e0`, `0x2cde430` (owner decided node-runtime in cecf34482b, correctly not counted),
  `0x2d25620` (abci, exchange and foundation one each), and the end-block root pair `0x5a07ec0`, `0x5a08720` (one abci and
  one exchange Location). The owner of that pair was decided abci in 15ac1e56e4 from its exclusive `engine.rs` Location,
  but the rule here does not use that decision; counting them would add 2 functions (4,280 B).
- The 99 library rows are serde, rmp_serde and serde_json generic instantiations for abci types; the registry convention
  tags them as dependency code, so they are not counted as first-party functions.

## Checks

[verify.py](verify.py) checks the table against the binary and the owners table only (not the registry): every row
is a complete FDE, every B row fits its Location rule, every M row is proved abci in `owners.tsv.gz`, every C row has
no Location and only counted callers, and the totals equal `summary.json`. Negative controls: dropping the first B or
M seed that calls a C row (`0x38c40f0`) makes a C row fail the caller rule, and moving one C start by 4 bytes is
rejected. Both hold ([offline.log](offline.log)).

[checks.py](checks.py) compares with [inventory v2](../RE-009-node115-abci-inventory-v2/README.md) and the owners
table:

- Of the 2,639 inventory v2 rows, 2,219 are A here, 11 B, 8 M, 47 C, 5 open. 192 (149,715 B) are registered under
  another component, and 136 unregistered rows (217,278 B) are not reached by the rules here: they have no abci
  Location, are not proved abci, and have callers outside the counted set (inventory v2 took them from owner leads). 21 (11,334 B) registered abci in inventory v2 are no
  longer abci windows.
- 109 counted rows (37,293 B) are not in inventory v2: 92 A windows registered since, 17 C callees.
- 200 A windows (117,938 B) have an owners.tsv owner other than abci: 90 unknown, 42 rmp_serde leads, 24 proved
  sysroot:core (drop slots), 17 action-wire leads and smaller groups. If all of them moved out, the count would be 2,194.

## Limits

- A rows follow the registry's component field; the 200 disputed windows above are listed, not re-assigned.
- C rows inherit the uncertainty of their callers. Functions reached only through function pointers that are not in a
  vtable (for example task or closure tables) are not reached.
- Compared counts come from the committed catalogue, which a central job regenerates; a later catalogue can differ.

## Reproduce

From the repository root, with `git lfs pull` done:

    python3 research/work-items/RE-009-node115-abci-function-inventory/inventory.py --write
    python3 research/work-items/RE-009-node115-abci-function-inventory/verify.py
    python3 research/work-items/RE-009-node115-abci-function-inventory/checks.py
    python3 tools/run_tests.py --only tests/test_abci_function_inventory_115.py
