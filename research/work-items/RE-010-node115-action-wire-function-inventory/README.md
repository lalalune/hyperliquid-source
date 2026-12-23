# RE-010: caller- and data-backed function inventory of action-wire in node #115

- Component: `action-wire` (issue #3912). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up action-wire, so that `total_function_windows` is a count from rules and not a guess?
- Claim status: the set is an observation under the rules below. The owners of A windows and of M rows are
  provisional (see "Limits").
- Method: the rules and code of [RE-004 fees function inventory](../RE-004-node115-fees-function-inventory/README.md)
  (itself from the staking and node-runtime inventories), with `ME = "action-wire"` and the action-wire seed set M.
  Built on main a4347e77d7; the compared counts read `research/catalogue/byte-coverage.json` as committed there.
  Every number below is in [offline.log](offline.log).

## Rules

Functions are the complete `.text` FDEs decoded by [RE-001 function owners](../RE-001-node115-function-owners/README.md).
A caller is a direct call, a RIP-relative address reference, or a function that references a `.data.rel.ro` vtable
holding the function.

| Set | Rule |
| --- | --- |
| A | Registered window with component `action-wire` and no `dependency` tag. |
| B `own-location` | Not registered. Its only non-travelling first-party panic Locations are action-wire files (`l1/src/action/`). |
| M `owner-inventory` | Not registered and not proved elsewhere, and either (1) a `type-strings` or `source-path` row of [RE-010 owned inventory](../RE-010-node115-action-wire-owned-inventory/README.md) (loads the serde `FIELDS`/`VARIANTS` slice or the inline wire names of an action-wire type), or (2) a row that RE-001 `owners.tsv.gz` marks `proved` for `component:action-wire` by a binary rule (in practice `own-type`: a serde derive of an action-wire type, which the RE-001 derived-code rule gives to the type owner), or (3) `type-fields`: it loads at least 2 of the serde field names of one struct variant of an action-wire enum, read from the source definition (`TYPE_FIELDS` in [inventory.py](inventory.py): `ValidatorL1VoteAction::E`, names `technicalStaker`, `treasuryStaker`, `treasuryEvmAddress`, `evmRebalanceContract`). Rule `registered-component` is left out: it repeats an old registry label (two such rows, 0x21d8d70 and 0x3b627f0, are no longer registered). |
| C | Not registered, no panic Location, and every caller is in A, B, M or C (repeated until nothing is added). |
| library, open (not counted) | As C, but with a vendored-crate Location (library), or with only `/rustc/` Locations or a proved other owner (open); also B candidates whose Locations are mostly other components (open `location-minority`). |

## Result

| Set | Functions | Bytes | Compared (catalogue) |
| --- | ---: | ---: | ---: |
| A registered | 4,559 | 4,442,798 | 4,557: 1,008 raw-equal, 3,548 equal outside relocations, 1 differs |
| B own-location | 2 | 2,130 | 0 |
| M owner-inventory | 19 | 190,453 | 0 |
| C private callee | 18 | 25,483 | 0 |
| **Counted** | **4,598** | **4,660,864** | **4,557** |
| library, only action-wire callers | 25 | 32,875 | not counted |
| open, location minority | 3 | 135,006 | not counted |
| open, sysroot Locations only | 2 | 12,442 | not counted |

`total_function_windows` for action-wire is 4,598 (1,008 raw-equal, 3,548 equal only outside relocations, 1 differing,
41 not compared). `research/progress.json` stores 1,008 and 3,548 by the rule of 450df4700d (catalogue windows without
a dependency tag: raw-equal, and relocation-qualified but not raw-equal).

- B: `0x36aa9a0`, `0x3c267e0` (`l1/src/action/rmp_signable.rs`).
- M (1): 2 type-string rows, 3,370 B (0x535af40 and 0x288a160 are now registered as foundation, vendored-crates).
  M (2): 12 own-type rows, 163,218 B, among them the nested `SpotDeployAction` decoders `0x3b3a5a0` (62,386 B) and
  `0x3b2db30` (51,810 B) and the vote ContentDeserializer bodies. M (3): 5 type-fields rows, 23,865 B,
  `ValidatorL1VoteAction` serializer bodies not yet registered: `0x46d1dd0`, `0x50cee10` (issue list; library before
  this rule because serde_json is inlined) and `0x290e590`, `0x290fc40`, `0x46cf1e0` (serde_json writers called from
  vendored-crates map/seq helpers, not reached before). The other ValidatorL1VoteAction serializers (`0x50cd9b0`,
  `0x50d0cc0`, `0x50d20a0`, `0x46d0470`, `0x46cde00`) are registered now. Every function in the image that loads 2
  or more of these names is registered or counted (`0x214fe50`, `0x3b0fdf0`, `0x512a040` carry `dependency:
  vendored-crates`).
- C includes the VoteGlobalAction serializer `0x46bd4e0`.
- A still holds 37 drop-glue windows (16,639 B) that RE-001 `owners.tsv.gz` proves to be sysroot:core drop glue; tagging
  them `dependency: rust-core` is a separate change.

## Limits

- The vote_global execution bodies `0x28cd7a0`, `0x538cd30`, `0x5397b50` (135,006 B) name vote_global.rs once and
  assets and dex-registry files three times each; the owner table leads them to dex-registry. Not counted.
- `0x5b58140` (Hip3DeployAction clone, 6,219 B) has only sysroot `alloc` Locations; not counted.
- 474 A windows (545,465 B) have another owner or none in `owners.tsv.gz` (mostly `lead` rows; listed by checks.py in
  [offline.log](offline.log)). 37 are `proved sysroot:core` by the `copy` or `drop-slot` rule and 9 are
  `proved component:transport` (GossipPriorityGasAuctionChange visitors, moved to action-wire after the table was
  written). These are review items. Each start is in exactly one set, so nothing is counted twice.
- `0x5b6ee00`, named in the issue, is registered `abci:rust-alloc`; `0x433e7a0`, `0x14cfa80`, `0x30a0690` are
  not reached from the action-wire set at all.

## Checks

[verify.py](verify.py) checks the table against the binary only: every row is a complete FDE, every B row fits its
Location rule, every M row is a seed row, every C row has no Location and only counted callers, and the totals equal
`summary.json`. Negative controls: dropping the B or M row that a C row is called from breaks the caller rule, and
moving one C start by 4 bytes is rejected. Both hold. [checks.py](checks.py) prints where each issue 3912 start sits
and the A windows the owner table assigns elsewhere.

Reproduce: `python3 research/work-items/RE-010-node115-action-wire-function-inventory/inventory.py`, then
`verify.py` and `checks.py`; test `tests/test_action_wire_function_inventory_115.py`.
