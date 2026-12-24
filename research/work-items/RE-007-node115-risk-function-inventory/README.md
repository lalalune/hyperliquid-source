# RE-007-node115-risk-function-inventory: which functions of node #115 are risk code

- Component: risk. Issue: #3916. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for the evidence sites and callers; inference for the owner.
- Gate effect: none. `total_function_windows` stays `null`. This packet narrows it to 823..923 functions.

## Question

The identity gate needs a fixed number of risk functions. The [earlier inventory](../RE-007-node115-risk-mapped-inventory/README.md)
lists 812, but it filled gaps with functions that merely lie between two risk windows. The
[neighbour test](../RE-001-node115-neighbour-attribution-test/README.md) showed that rule is often wrong, and the
[ownership tables](../RE-001-node115-function-owners/README.md) have since found risk decoders far away from that area.
Which functions have evidence in the binary?

## Result

1,324 candidates were checked: the earlier inventory, every function the ownership tables give to risk, every registered
risk window and the 229 functions of the current work list.

| Status | Functions | Bytes | Compared | Meaning |
| --- | ---: | ---: | ---: | --- |
| confirmed-type | 233 | 615,771 | 172 | refers to the derive string of a risk type |
| confirmed-location | 42 | 100,509 | 14 | its first-party panic Locations are all in `l1/src/clearinghouse/` or `l1/src/spot_clearinghouse/` |
| confirmed-registered | 548 | 215,145 | 548 | registered first-party risk window; the owner was not reviewed again here |
| **confirmed** | **823** | **931,425** | **734** | 89 functions, 518,838 B uncompared |
| lead-called-only-by-risk | 87 | 105,438 | 0 | every caller in `.text` is confirmed; may still be a library generic |
| lead-risk-among-callers | 13 | 15,410 | 0 | a confirmed caller and others |
| no-risk-evidence | 313 | 551,224 | 0 | no string, Location or confirmed caller points to risk |
| other-registered | 82 | 170,194 | 82 | registered under another component or as a dependency |
| other-proved | 6 | 11,745 | 0 | the ownership tables prove another owner |

- 823 is a lower bound. 923 adds both kinds of lead. It is not a strict upper bound: a risk function without strings,
  Locations or a confirmed caller would be in `no-risk-evidence`, and functions outside the candidate set were not searched.
- 135 confirmed functions (617,037 B) are missing from the 812. Most uncompared bytes are there: the decoders
  of `Clearinghouse`, `SpotClearinghouse`, `Oracle` and `ReferenceOracle`. 82 of the leads (103,499 B) are missing too.
- 86 of the 812 have no risk evidence, 19 are registered elsewhere, and one is proved to be assets code.
- 0x446c200 (24,065 B), whose purpose the issue leaves open, is auto-deleveraging. It is in `clearinghouse.rs:1832` and loads
  "Auto-deleveragings triggered" and "Not performing auto-deleveraging because shortfall is acceptable" (sites 0x446d47d and 0x446d592).

## Method and checks

`inventory.tsv` holds one row per function. `site` is the instruction, `ref` the address it loads, `text_va` the text.
Type owners and the choice between own and inlined Locations come from the ownership tables. The candidate callers came from a
decoder-based scan of all `.text`. `verify.py` does not reuse that scan. It

1. checks each row against `.eh_frame` and each evidence row at its instruction, pointer slot and text;
2. searches every byte offset of `.text` for a rel32 operand that reaches one of the 87 functions or a pointer slot that holds its
   address, and requires every hit inside one instruction to lie in a confirmed function;
3. rejects seven corrupted rows and reports an eighth.

The search covers operands at the end of an instruction, which is where calls, jumps and `lea` keep them. It does not follow a
function pointer taken from the middle of a vtable, so a slot alone is no caller.

```sh
python3 research/work-items/RE-007-node115-risk-function-inventory/verify.py   # 15 s; needs numpy, capstone 5.0.7
```

## Call targets not yet covered (snapshot, registry at commit 6df1874449)

[calltargets.py](calltargets.py) disassembles every registered risk window (877 windows, 518,358 B) and lists
the functions they call (call/jmp rel32, call/jmp through a RELATIVE pointer slot) or whose address they take
(lea rip-relative), when no registered node115 window covers that function. Result in
[calltargets.tsv](calltargets.tsv) and [offline.log](offline.log):

- 1,134 functions are referenced from risk windows; 99 of them (76,951 B) are not covered by any window.
- By the owner table (context, not proof): serde_json 27 (26,326 B), unknown 17 (5,436 B), risk 15 (15,380 B),
  rmp_serde 12 (6,970 B), alloc 7, exchange 5, assets 4, hashbrown 3, core 3, action-wire 2, dex-registry 2, indexmap 2.
- The unknown ones are mostly drop glue (286 and 544 B) and 5 to 17 B thunks called from registered copies of risk decoders.
- All 99 are already allocated to a swarm part list (3 to risk-lead, 3 to risk-p02, the rest to other lanes), so no target is orphaned.
- The list is a snapshot and shrinks as other work registers windows; rerun the script for the current state.
  The script checks one known edge (0x29f9d9f calls 0x24e5d00) and fails if the scan misses it.
- Gate effect: none. The identity gate needs these targets closed or registered under their real owners;
  this list says which ones are still open.

## Recount against the registry (snapshot, registry at commit a24933b007)

[recount.py](recount.py) counts the inventory rows that a registered node115 window now covers (a window starting at the
row's start_va). Output in [offline.log](offline.log); the rows still open are in [recount.tsv](recount.tsv).

| Status | Functions | Covered, risk | Covered, other component | Open | Open bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| confirmed-type | 233 | 175 | 40 | 18 | 249,140 |
| confirmed-location | 42 | 26 | 0 | 16 | 78,015 |
| confirmed-registered | 548 | 527 | 21 | 0 | 0 |
| lead-called-only-by-risk | 87 | 36 | 27 | 24 | 57,013 |
| lead-risk-among-callers | 13 | 4 | 3 | 6 | 9,940 |

- 34 confirmed functions (327,155 B) are open. 18 of them (249,140 B) are the MessagePack and JSON decoders of
  `Clearinghouse`, `SpotClearinghouse`, `Oracle` and `ReferenceOracle`; the other 16 carry first-party Locations in
  `l1/src/clearinghouse/` or `l1/src/spot_clearinghouse/`, led by 0x446c200 (auto-deleveraging, 24,065 B) and 0x4473d10 (13,269 B).
- The 61 confirmed functions now covered under another component were read one by one (observation from their window
  labels and the evidence of their rows): serde and serde_core generic instances of risk types (`RawMarginTable`,
  `RawMarginTier`, `MarginTierSerde`, `ScalarUpdates`) registered as dependencies, `Visitor::expecting` of action structs
  (`LiquidateAction`, `UpdateUserLeverageAction`, `TopUpStrictIsolatedMarginAction`, `ValidatorL1UpdateReferenceOracleAction`)
  under action-wire, `Clearinghouses` under dex-registry, `PerpData` and `ReferenceOracleConfigChange` decoders of other
  type families, copies of risk bodies registered under exchange and foundation, and 0x3c43150, whose only first-party
  Location is `l1/src/perp_meta.rs:247:72` (assets). None was moved.
- The registry holds 998 risk windows; 184 of them (124,898 B) start outside the inventory's candidate set, so the inventory
  is no longer a complete candidate list. `total_function_windows` stays `null` until a new inventory includes them.
- Gate effect: none.

## Inventory v2: every registered risk window is a candidate (snapshot, registry at commit 89de7d70ed)

[inventory_v2.py](inventory_v2.py) adds to the candidate set every node115 window registered under component `risk`
(in `research/byte-windows.json` and in every shard) whose start is not an inventory row, and classifies each one from the
bytes of node #115 with the same evidence kinds `verify.py` checks (type derive string, risk-file Location, rel32 callers).
Its output is in [offline.log](offline.log) and the rows are in [inventory_v2.tsv](inventory_v2.tsv). The `re001_owner` and
`re001_rule` columns copy the owner from the RE-001 owners table when Git LFS has fetched it.

Observations:
- The registry holds 1,020 risk window starts; 199 are outside the inventory. All 199 are one complete `.eh_frame` FDE.
- 1 has a risk Location: 0x3d987f0 (834 B) refers to `l1/src/clearinghouse/clearinghouse.rs:544:18` (site 0x3d98976).
  It is registered in `fp-orderbook.json` with component `risk`.
- 31 (13,709 B) are called only by confirmed rows; 4 of them carry a dependency tag.
- 28 (28,737 B) have a confirmed caller among others: 20 dependency-tagged, 4 drop glue, 4 first-party.
- 139 (94,905 B) have no binary evidence of risk ownership beyond their own label: 54 dependency-tagged (48,198 B) and
  85 first-party (46,707 B).

| Set | Functions | Bytes |
| --- | ---: | ---: |
| confirmed, inventory v1 | 823 | 931,425 |
| confirmed, new in v2 | 1 | 834 |
| confirmed lower bound | 824 | 932,259 |
| new leads called only by risk | 31 | 13,709 |

Denominator ingredients (same run, `denominator()` in the script). Each v1 row is placed by the window that now starts at it:

| Set | Functions | Bytes |
| --- | ---: | ---: |
| A: confirmed, registered as risk (722) or open (29), plus the new v2 row (1) | 752 | 702,413 |
| B: called only by confirmed risk code, first-party: v1 risk 26, v1 open 23, v2 27 | 76 | 100,732 |
| C: risk label only, first-party (85 registered-only, 4 with a risk caller among others) | 89 | 49,470 |
| excluded: v1 confirmed rows under another component | 62 | 115,575 |
| excluded: v1 confirmed rows whose risk window is dependency-tagged | 10 | 114,271 |

A is the binary-backed lower bound for `total_function_windows` (752); A+B is 828 and A+B+C is 917. Which one is
recorded is a review decision, not made here.

Inferences and unknowns:
- 548 of the 824 confirmed rows are `confirmed-registered`: their evidence is the registry itself at the time of v1, not
  a byte reference. The lower bound is only as strong as those windows attributions.
- Of the 85 first-party registered-only windows, 35 have another owner in the RE-001 table: 15 MessagePack field visitors
  of risk types (`OraclePx`, `MarginTierSerde`, `MarginTableSerde`, `RawMarginTier`, `RawMarginTable`) that RE-001 gives to
  foundation by its inventory rule although only risk calls them; 11 serializers of risk types (`PositionMap`,
  `PxEmaTracker`, reference oracle price) that RE-001 gives to rmp_serde, serde_core or serde_json by the library-Location
  or callers-dependency rule; 0x366cc80 (assets, by caller); 0x4dbf480 (dex-registry, by caller; a differing-callee copy of a
  risk body); 0x3cebeb0 (sysroot:alloc by Location); and 6 with no RE-001 owner, of which 5 are the outcome and question
  ID admission checks 0x469b020..0x469b730 (RE-001-node115-market-id-lookups allocates them to risk by convention).
  None was moved here: each needs its own caller and type check.
- Outcome and question metadata (`OutcomeEntry`, `OutcomeSpec`, question rmp/json, market-id admission, about 40 windows)
  is held by risk by convention in several packets; the binary does not yet show a risk source file for it.
- `total_function_windows` stays `null`. A denominator needs a decision on drop glue and serde monomorphs of risk types
  (risk, or `sysroot:core` / the serde crate as the owners table does) and a review of the 85 registered-only first-party
  windows. Gate effect: none.

## Unwind records of the risk windows (2026-12-24)

[unwind_gap.py](unwind_gap.py) lists the relocation-qualified risk code windows that have no registered
.eh_frame record in RE-002-node115-unwind-data-windows, with the result of RE-002-node115-unwind-comparison
for each. Snapshot at main 4db30b8bc9 ([unwind_gap.tsv](unwind_gap.tsv), [offline.log](offline.log)):

| | Windows | Bytes |
|---|---:|---:|
| Risk windows with a registered FDE | 475 (474 first-party, 1 dependency) | |
| Without one | 631 (466 first-party, 165 dependency) | 790,002 |
| of which never in the unwind comparison | 527 | |
| of which compared equal, harness not extracted yet | 99 | |
| of which differing only in padding | 5 | |

Observation only: no window is added and no gate changes. The identity gate needs these records. Most of the 527
were registered after the unwind comparison ran, so the comparison has to be rerun over their harnesses first;
the 99 equal ones only need the extraction step of RE-002 #11364.

## Next

Settle the 85 registered-only first-party windows (start with the 35 that RE-001 owns elsewhere), then settle the
drop-glue and serde-monomorph convention, then record the denominator.
