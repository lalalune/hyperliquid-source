# RE-004: caller- and data-backed function inventory of fees in node #115

Superseded as the source of the fees total by [RE-004-node115-fees-binary-inventory](../RE-004-node115-fees-binary-inventory/README.md), which
decides the list from the binary. The table below is the older, registry-derived count.

- Component: `fees` (issue #3913). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up fees, so that `total_function_windows` is a count from rules and not a guess?
- Claim status: the set is an observation under the rules below. The owners of A windows and of M rows are
  provisional (see "Limits").
- Method: the rules and code of
  [RE-008 staking function inventory](../RE-008-i3928-staking-function-inventory-115/README.md) (itself from
  [RE-012 node-runtime](../RE-012-node115-node-runtime-function-inventory/README.md)), with `ME = "fees"` and the fees seed set M.
  Built on main 645b7ccaad; the compared counts read `research/catalogue/byte-coverage.json` as committed there.

## Rules

Functions are the 135,313 complete `.text` FDEs, decoded by
[RE-001 function owners](../RE-001-node115-function-owners/README.md). A caller is a direct call, a
RIP-relative address reference, or a function that references a `.data.rel.ro` vtable holding the function.

| Set | Rule |
| --- | --- |
| A | Registered window with component `fees` and no `dependency` tag. |
| B `own-location` | Not registered. Its only non-travelling first-party panic Locations are fees files. |
| M `owner-inventory` | Not registered and not proved to belong elsewhere by `owners.tsv.gz`: a row of class `fees-direct`, `fees-core`, `fees-struct-writer` or `fees-field-root` in [RE-004 fees owner inventory](../RE-004-node115-fees-owner-inventory/README.md) (a fees panic Location or serde type name, a FeeTracker closure method, the FeeTracker key writer, or a callee right after a FeeTracker key load). |
| C | Not registered, no panic Location, and every caller is in A, B, M or C (repeated until nothing is added). |
| library, open (not counted) | As C, but with a vendored-crate Location (library), or with only `/rustc/` Locations or a proved other owner (open). |

M exists because the FeeTracker and FeeSchedule decoders and the user-state field writers carry serde Locations and
type names, not fees source paths, and would otherwise not be counted.

## Result

| Set | Functions | Bytes | Compared (catalogue) |
| --- | ---: | ---: | ---: |
| A registered | 432 | 465,704 | 432 (77 raw-equal), 465,704 B |
| B own-location | 0 | 0 | 0 |
| M owner-inventory | 0 | 0 | 0 |
| **Counted** | **432** | **465,704** | **432** |
| library, only fees callers | 0 | 0 | not counted |

`total_function_windows` for fees is 432: 77 raw-equal, 355 equal only outside relocation
fields, 0 differing and 0 not compared. Rerun of 2026-12-25 on main `10aff042f7` after a catalogue run (#3929):
the previous count was 429. New counted rows: `0x54c6f10`, `0x54c7b10`, `0x5b49e20`. No counted row left.

The earlier runs, newest first. The previous count was 429 (77 raw-equal, 351 equal only outside relocations, 1 not yet compared in the
committed catalogue: 0x3876290, registered by RE-004-node115-fees-solvency-leaf). Run 24
(2026-12-25, main 0b5f178f3a): nine A rows join and none leaves. 0x28b6790, 0x3c1c2d0, 0x28b87e0, 0x3c1d830, 0x2c2cb40, 0x3876290, 0x3ebfdb0
and 0x4d77470 are new, and 0x413c740 was the library row. The registered owner is taken as it stands: owners.tsv has a lead for another
owner for eight of the nine, and 0x4d77470 is registered as fees again; the run of 2026-12-23
had recorded it as re-owned.

Previous count 420 (77 raw-equal, 342 equal only outside relocations, 1 not compared: 0x3c1ae50). Run 23b (2026-12-24 23:55Z): 0x3c15ba0, 0x3c16680 and 0x3c193d0 are now compared, matched by
RE-004-node115-fees-perp-quote-exact, -spot-quote-exact and -register-referrer-exact. Run 23 (2026-12-24, main 4db30b8bc9): 0x24a5b60 (227 B, xcopy of
node115-info-amount-chain-2edf980) is now component info-api and left set A; accepted (its source window is info-api). Run 22 (2026-12-23 ~14:50Z, main a928db3458): the three B rows 0x2beafb0, 0x54c2af0 and
0x54c4510 (per-user fee updates, 6,680 B each) are now A rows, registered and compared by 28ac0c6cc2
(RE-004-fees-update-triplets). +1 A row 0x4daa060 (233 B, FeeTracker code_to_referrer writer), moved abci->fees by 6158f85f70
because its only caller is the FeeTracker serializer; accepted. The library row 0x464f440 (serde_json, 1,719 B) left the
only-fees-callers list: it is now registered as foundation/vendored-crates (node115-node115-json-entry-rows-464f440).
B is empty, so verify.py's shift control now shifts the first A row.

Previous count 420 (77 raw-equal, 336 equal only outside relocations, 7 not compared). Run of
2026-12-23 ~14:30Z: +2 A rows, 0x2d55e70 (219 B) and 0x2d56750 (233 B), serialize_field bodies with their key literal inlined
(node115-fp-i3923-abci-l1map-w2-*). 257b88177c (abci lead) moved them to fees because their only reference is a call from
0x28b7cf0 (FeeTracker SerializeStruct). They are key-specific, not the generic L1Map body that the foundation rule keeps;
accepted. After the next catalogue run both are compared: equal outside relocations (215 and 229
non-relocation bytes equal), not raw-equal.

Previous count 418 (77 raw-equal, 334 equal only outside relocations, 7 not compared). Run of
2026-12-23 ~13:00Z: totals unchanged; 5 more A rows compared in the catalogue (406 -> 411, 405,387 -> 414,934 B), among them
0x5499f70 DayParent, now matched outside relocations by 6ed4bf4c3b (RE-004-node115-agy-fees-day-parent, window
node115-agy-fees-day-parent-5499f70, reviewed: own rustc build, 0 non-relocation diffs, test passes).

Previous count 418 (77 raw-equal, 329 equal only outside relocations, 12 not compared). Change from 419
(run of 2026-12-23 ~12:30Z): -1 A row, 0x4d77470 (287 B, node115-dcopy-4d77470), which 7e19153046 (RE-001 copy rerun) re-owned to
risk from its own callers: 0x4d705e0 (risk, perp clearinghouse user record MessagePack writer), 0x4d78c10 and 0x52c1530
(foundation vendored rmp-serde collect_seq). Its twin 0x548e850 (fees skip-zero pair) has the single caller 0x52fc590. Accepted.

Previous change, 416 -> 419 (run of
2026-12-23 ~11:45Z): +4 A rows registered under fees by a74bcca5b6 (RE-002-node115-state-sequence-writers, issue 3929): 0x220f5b0,
0x5279c20, and 0x224f760, 0x52c45b0, which were library rows with only fees callers before. They carry rmp_serde Locations and no
dependency tag, like the 39 serde leads in A below. -1 M row: 0x4816260 is not a fees record. Its only caller 0x4a426f0 is the risk
window "any_inner of the perp clearinghouse's UserState", whose same-length twin 0x1a212f0 calls the registered risk window 0x183e180
(visit_seq of the same UserState) in the same call slot ([excluded.py](excluded.py), `SEED_OTHER_OWNER` in inventory.py). The fee
volume type names that seeded it are fields of that record. It is left to risk.

The 2026-12-23 drop from 428 to 416:
the FeeTracker and user-state decoders of set M (0x1ed4320, 0x40ebcb0, 0x220fe90, 0x4196d10, 0x528ece0, 0x414f2d0, 0x4816a20) and the
private callees 0x419fe50, 0x41a6090 are now registered with component fees but dependency vendored-crates (serde instantiations of fees
types), so they are not first-party; 0x28b6790 and 0x3c1c2d0 were private callees of those decoders and left set C with them; the four
differing-callee copies 0x23cc3b0, 0x4493cd0, 0x537dc30, 0x5ab80d0 are registered under component exchange by e98285d373. New A rows:
0x273ab80 (node115-fees-referrer-stage-273ab80) and 0x28b6160 (node115-xcopy-28b6160). 0x2f932a0, 0x36a1c20, 0x28b6ee0, 0x3c1bd60,
0x3c1dc70 and 0x413d530 moved into set A when they were registered. Set C is now empty, so verify.py's negative controls are a shifted seed start and an
A row relabelled M (both rejected) instead of the C-based controls.

- B: the per-user rate selection `0x2beafb0`, `0x54c2af0` and `0x54c4510` (`l1/src/scaled_vlm.rs`).
- M: none. `0x4816260` (formerly listed as a FeeTracker decoder) is the perp UserState visit_seq, owner risk (above).
- 9 A windows are registered without a compared body in the catalogue: the quotes `0x3c15ba0` and `0x3c16680`, the referrer
  registration `0x3c193d0`, the distribution `0x3c1ae50` and the day writer `0x5499f70` (registered extents without an equal body),
  and the four state-sequence writers of a74bcca5b6 until the catalogue includes them.

## Checks

[verify.py](verify.py) checks the table against the binary only: every row is a complete FDE, every B row fits its Location
rule, every M row is a seed row of the owner inventory, every C row has no Location and only counted callers, and the totals
equal `summary.json`. Negative controls: dropping the B or M row that a C row is called from breaks the caller rule, and
moving one C start by 4 bytes is rejected. Both hold.

[checks.py](checks.py) compares with the owner inventory, the issue list and the owners table:

- Every `fees-core` and `fees-struct-writer` row is in A. Of 26 `fees-direct` rows, 3 are B and 5 M, and 18 are registered
  under a `vendored-crates` tag (9 fees, 9 foundation), so they are not counted.
- All issue items are counted except `0x549fe10` (Flags pretty JSON, 719 B): it carries a serde_json Location and its only
  caller `0x5001c10` is registered under dex-registry with a vendored-crates tag ([excluded.py](excluded.py)).
- 91 A windows (75,577 B) have an owners-table owner other than fees: 49 serde_json, serde_core or rmp_serde leads (probably
  generic instantiations over fees types that may need a `dependency` tag), 4 hashbrown, 1 indexmap, 4 sysroot:alloc leads, and
  4 proved sysroot:core by the copy rule: the destructors `0x3f3c160` (FeeTracker) and `0x3f3b5c0` (FeeSchedule) and their
  xcopy twins `0x3029470` and `0x3028a30`, which are drop glue of fees types. The rest are single leads to other components or unknown (checks.py lists them). If all 91 moved out, the count would be 328.

All commands and outputs are in [offline.log](offline.log).

## Limits

- Not searched: fees code inlined completely into a function of another component, and fees functions without a Location
  that are also called from outside the set (shared helpers). Both would raise the count.
- Not counted because no rule admits them: `0x549fe10` (above), 28 `fees-exclusive` rows of the owner inventory that no
  rule here admits (a Location, or a caller outside the counted set), and the 31 open rows of the owner inventory.
- M follows the owner inventory, which is earlier evidence (its records.json predates later registrations). M is empty now.
- The count moves when windows are registered under fees or moved out. Rerun `inventory.py --write` and update
  `research/progress.json` in the same commit.

## Reproduce

    python3 research/work-items/RE-004-node115-fees-function-inventory/inventory.py --write
    python3 research/work-items/RE-004-node115-fees-function-inventory/verify.py
    python3 research/work-items/RE-004-node115-fees-function-inventory/checks.py
    python3 research/work-items/RE-004-node115-fees-function-inventory/excluded.py
    python3 tools/run_tests.py --only tests/test_fees_function_inventory_115.py
