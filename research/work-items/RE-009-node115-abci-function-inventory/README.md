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
  The seed set M differs: here it is the unregistered functions that `owners.tsv.gz` proves to be abci. The current
  counts use the registry and byte catalogue from `d6bea739e5` (2026-12-26).

## Rules

Functions are the 135,313 complete `.text` FDEs decoded by
[RE-001 function owners](../RE-001-node115-function-owners/README.md). A caller is a direct call, a RIP-relative
address reference, or a function that references a `.data.rel.ro` vtable holding the function.

| Set | Rule |
| --- | --- |
| A | Registered window with component `abci` and no `dependency` tag. |
| B `own-location` | Not registered. Its only non-travelling first-party panic Locations are abci files. |
| B `own-location-majority` | Not registered. More abci Locations than of any other component. |
| B `lead-decision` | Not registered, abci a Location minority, owner settled by a reviewed lead decision (`DECIDED` in inventory.py names the README with the evidence). |
| M `owners-proved` | Not registered, not B, and `owners.tsv.gz` class `proved` with owner `component:abci`. |
| C | Not registered, no panic Location, and every caller is in A, B, M or C (repeated until nothing is added). |
| node-runtime `lead-decision` (not counted) | The [startup ownership decision](../RE-009-node115-abci-owner-evidence/README.md) assigns the restore and loader functions to node-runtime. |
| library, open (not counted) | As C, but with a vendored-crate Location (library), or with only `/rustc/` Locations or a proved other owner (open); or Locations where abci is a minority and ownership is undecided (open). |

M replaces the staking packet's mapped-closure seed. The older abci mapped inventory used a neighbour rule that named
the right owner in 78 of 195 checked cases, so it is not used as a seed.

## Result

| Set | Functions | Bytes | Compared (catalogue) |
| --- | ---: | ---: | ---: |
| A registered | 2,392 | 1,094,012 | 2,391 (2,390 raw-equal), 1,092,979 B |
| B own-location | 0 | 0 | 0 |
| B own-location-majority | 3 | 20,602 | 0 |
| B lead-decision | 1 | 8,099 | 0 |
| M owners-proved | 0 | 0 | 0 |
| C private callee | 1 | 1,033 | 0 |
| **Counted** | **2,397** | **1,123,746** | **2,391** |
| library, only abci callers | 12 | 24,963 | not counted |
| open, only abci callers | 3 | 14,367 | not counted |
| node-runtime, startup pair | 2 | 21,799 | not counted |

The registry assigns the state setup at `0x548ce30` to ABCI. Its 2,701 bytes match after placement.
The startup functions `0x2ae41e0` and `0x2cde430` belong to node-runtime. Each has eight node-runtime
Locations and two ABCI Locations. No counted start appears in both refreshed inventories.

Since the previous list, 36 starts left for l1-shared (22), action-wire (8), exchange (3)
and vaults (3). The 23 additions are 22 registered functions and the private callee
`0x3d6c790` of `0x41f9720`. The five-byte jump at `0x2330440` now counts in A and
matches outside relocation fields. The rebuild at `0x452aab0` still differs in size.
Four B rows and one C row have no registered window.

## Earlier inventories

The f64066e846 rerun counted 2,410 functions. Owner fix of 2026-12-25 ([copy registration](../RE-001-node115-exact-copy-registration/README.md)): the copies
`0x4210800` (evm), `0x43cb780` and `0x43cc970` (vendored rmp-serde code) leave, because the hourly copy job had undone their recorded moves.
`0x457cf60` was an open row and is now registered. One A row, `0x452aab0`, has no compared body: its rebuild has another extent.

Previous count: 2,412, rerun on main 0b5f178f3a (2026-12-25): 35 A rows joined and `0x282e4e0` left. 14 of the 35 were counted before
(the B row `0x38c40f0` and 13 C rows), 5 were library or open rows and 16 were new.

Before that: 2,392 (in `research/progress.json`), rerun on main HEAD ff11645bf7 (offline.log).
Since the d1535e8c40 run (2,388): the history records `0x5a03fa0`, `0x5a046f0` moved from C to A
(RE-009-node115-abci-end-block-history), 4 open only-abci-caller rows are now registered abci windows (A, +4), and 4 library
rows were registered with a dependency tag. The change from the a8b56be278 run (2,387 functions, 1,105,329 B) is the lead decision for `0x2d25620` (8,099 B,
B lead-decision, see below); every other set is unchanged. The run before that counted 2,423 functions (1,062,945 B: A 2,376, B 9, C 38). Net changes between those two runs: B 9 -> 4 and C 38 -> 16
(rows now registered, so in A, or no longer called only from counted rows), library 57 -> 19 (rows registered with a
dependency tag leave the set), and abci-lead moved 59 windows whose type or sole caller belongs to another component out of
abci (RE-001-node115-function-owners, moved-windows.tsv), so they are no longer counted. Parts registered further abci
windows in the same period. verify.py's
seed control now falls back to an A row: no B or M row is the only caller of a C row any more. The first run
(56c66e7107) counted 2,394 functions (1,021,187 B: A 2,311, B 11, M 8, C 64).

- B own-location: none left; `0x38c40f0` (archive step) is registered now.
- B own-location-majority: the apply_block functions `0x2d23610`, `0x5a04e40`, `0x5a06600` (8 abci Locations, one
  exchange or foundation Location).
- M in the first run (all registered abci windows now): the HashSignatureTracker readers `0x1ef3000`, `0x1f8c2f0` (9,838 B), `0x4000c30`, `0x40fd150` (9,410 B),
  `0x2ff1ad0`, `0x2ff22a0` (1,990 B) and the AbciStateDe JSON readers `0x1f3d760`, `0x404c260`.
- B lead-decision: `0x2d25620` (abci, exchange and foundation one Location each), the catch-up end-of-block step. Owner
  evidence (shared engine.rs 316:46 line with the registered root pair, callers, call order with the history records inlined) is in
  RE-009-node115-abci-owner-evidence, section "Catch-up end-of-block step".
- Node-runtime startup: `0x2ae41e0` and `0x2cde430` each have eight Locations in hl_node.rs and two in abci/state.rs.
  The ownership decision in cecf34482b applies to both. Their 21,799 bytes remain outside the ABCI count.
  The original offline.log predates the label change.
- The end-block root pair `0x5a07ec0`, `0x5a08720` was listed here in the
  previous run; it is now a registered abci window (abci-end-root.json), so it counts in A.
- The 15 library rows (19 and 57 in earlier runs, 99 in the first) are serde, rmp_serde and serde_json generic instantiations for abci types; the registry convention
  tags them as dependency code, so they are not counted as first-party functions.

## Checks

[verify.py](verify.py) checks the table against the binary and the owners table only (not the registry): every row
is a complete FDE, every B row fits its Location rule, every M row is proved abci in `owners.tsv.gz`, every C row has
no Location and only counted callers, and the totals equal `summary.json`. Removing the sole caller `0x41f9720` breaks the C rule.
Shifting the callee start by four bytes fails the extent check. See [the current replay](refresh.log)
for these controls and the cross-check against inventory v2 and the owner table.

### Earlier cross-check against inventory v2

- Of the 2,639 inventory v2 rows, 2,250 are A here, 9 B, 27 C, 5 open. 188 (147,157 B) are registered under
  another component, and 133 unregistered rows (203,247 B) are not reached by the rules here: they have no abci
  Location, are not proved abci, and have callers outside the counted set (inventory v2 took them from owner leads). 26 (12,416 B) registered abci in inventory v2 are no
  longer untagged abci windows.
- 136 counted rows (63,544 B) are not in inventory v2: 125 A windows registered since, 11 C callees.
- 230 A windows (140,880 B) have an owners.tsv owner other than abci: 95 unknown, 53 rmp_serde leads, 25 proved
  sysroot:core (drop slots), 15 action-wire leads, 5 proved evm and smaller groups. If all of them moved out, the count
  would be 2,193.

## Limits

- A rows follow the registry's component field; the owner table can disagree with the current registry.
- C rows inherit the uncertainty of their callers. Functions reached only through function pointers that are not in a
  vtable (for example task or closure tables) are not reached.
- Compared counts come from the committed catalogue, which a central job regenerates; a later catalogue can differ.

## Reproduce

From the repository root, with `git lfs pull` done:

    python3 research/work-items/RE-009-node115-abci-function-inventory/inventory.py --write
    python3 research/work-items/RE-009-node115-abci-function-inventory/verify.py
    python3 research/work-items/RE-009-node115-abci-function-inventory/checks.py
    python3 tools/run_tests.py --only tests/test_abci_function_inventory_115.py
