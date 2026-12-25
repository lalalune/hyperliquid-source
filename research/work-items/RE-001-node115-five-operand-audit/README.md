# RE-001-node115-five-operand-audit: do the compiled objects of five components hold what the node holds?

- Components: `vaults` (#3925), `staking` (#3928). Part of each; no issue is finished by this.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. It is read as data and never run.
- No gate is requested or changed. No registry row is changed by this packet.

## Question

A window can be raw-equal although its source is wrong: relocation fields are filled with the destination read from #115 (owner decision,
2026-12-17), so the bytes say nothing about what the compiled operand pointed to. For every window below, and for every operand that
reaches `.rodata`, `.data.rel.ro`, `.data` or `.bss`: does the compiled object behind the row hold the same content as #115 holds there?

The method is that of [RE-001-node115-operand-content-audit](../RE-001-node115-operand-content-audit/README.md), which covered transport,
bridge, fees and action-wire. Its scripts are copied here and changed as listed under Method.

## Windows

Registry of commit 85b70f68ba: 1,292 windows, 10,449 data operands.

| Windows | vaults | staking |
| --- | ---: | ---: |
| registered | 236 | 736 |
| by inventory | 59 | 261 |

*Registered*: first-party rows tagged with the component. *By inventory*: rows tagged otherwise (another component, or a dependency) that
the binary inventory of the component counts as its own. Rows labelled as another extent are no match and are left out.

## Result

Fields per component and class. In brackets: windows with at least one such field, so one window can be in several lines.

| Class: fields (windows) | vaults | staking |
| --- | ---: | ---: |
| equal | 1,035 (145) | 2,424 (372) |
| differs | 15 (7) | 77 (42) |
| never compiled | 15 (15) | 35 (35) |
| not recorded in the evidence | 1,454 (171) | 5,278 (602) |
| only a path or line difference | 42 (14) | 74 (32) |
| all fields | 2,561 | 7,888 |

*Not recorded in the evidence* means that no packet kept the compiled content and no build was made here to look: **open, not a pass**.
*Only a path or line difference*: both sides are a panic `Location` or a source path. Every field is in `findings.tsv.xz`; those that are
neither equal nor open are in [notable.tsv](notable.tsv). [counts.json](counts.json) has the numbers per scope and the open fields per packet.

| Whole windows | vaults | staking |
| --- | ---: | ---: |
| windows | 295 | 997 |
| no operand that reaches data | 20 | 127 |
| every data operand equal | 89 | 237 |
| not settled | 186 | 633 |

"Equal" rests on what packets wrote down about their own objects. **No harness was compiled again for this audit**, unlike in the reference packet:

| Basis of "equal" | vaults | staking |
| --- | ---: | ---: |
| record | 582 | 1,523 |
| read in harness source | 21 | 7 |
| only the verdict kept | 304 | 574 |
| end of path or no path | 124 | 139 |
| placed | 4 | 181 |

- `record`: a packet that the row cites had written the compiled content down, and it is compared with #115 again here.
- `read in harness source`: the text stands in the harness source at the place that the packet names; no object was kept or compiled to show it.
- `only the verdict kept`: that packet compared the contents itself and kept only its answer, or its census refuses a window with another
  constant or jump table. This is weaker: it repeats what the packet says.
- `end of path or no path`: a Location whose line and column agree, but the packet kept only the end of the path, or only its length.
- `placed`: a data packet rebuilt a harness and kept the object that this field reaches. It keeps equal objects only, so it can only confirm.

### Contents that are wrong or only stand-ins

No field differs among the contents that packets recorded about their own objects. The following 142 fields came to light by **reading the
harness sources**. They are typed out in `notable.tsv` with address, offset and both contents. The code around them is unaffected: these
are the texts that an error message prints, or a field name of the same length.

| fields | windows | harness | text in the harness | text in #115 |
| ---: | --- | --- | --- | --- |
| 49 | visit_seq of serde records | RE-005-node115-wave20-serde-core-census | `struct S2 with 2 elements`, `struct S3 with 3 elements` (generic records) | EpochValues, EpochDelegation, ValidatorState, TotalWithdrawal, Vote; vaults: Ownership, ParentVaultState |
| 40 | serialize_field | RE-005-node115-wave20-serde-json-b-census | a synthetic key of the right length (`gen.py`, `key`) | `validator_to_profile`, `pending_withdrawals`, `user_states`, `relationship` and others |
| 22 | StakingLink readers | RE-008-alt-epoch-records (12, and 6 for LockedWei), RE-010-alt-trading-state-json-decoders (4) | variants `Requested`, `Linked`, `Staker`; `struct LockedWei` | `StakingLink::StakingUser`, `StakingLink::TradingUser`; `struct Delegation` |
| 12 | 0x1841ea0, 0x2fc8920, 0x4819c20 | RE-008-alt-global-votes | `struct EpochVote with 4 elements` | `struct ActionTracker with 4 elements` |
| 9 | Visitor::expecting of vaults | RE-001-node115-first-party-debug-wave1-census | a run of `x` | `tuple struct Share`, `struct Ownership`, `struct variant VaultRelationship::Parent` |
| 6 | state readers | RE-008-alt-staking-decoders | `struct Withdrawal with 2 elements` | `struct CWithdrawal with 2 elements` |
| 3 | 0x2ed8c30 | RE-011-i3921-info-api-json-serializers-wave2-115 | `PortfolioLinkStatus` | `VaultRelationship` |
| 1 | 0x3d2e6a0 | RE-009-i3923-abci-rmp-serde-wave12 | `key_len_20_aaaaaaaaa` | `native_token_reserve` |

For StakingLink the harness has none of the two names, so the text differs whichever variant was paired; the pairing itself is not recorded.
Nothing is repaired in this packet. The 9 vaults formatters are the subject of a packet of their own.

### Bodies used for more than one window: 167 rows

`reuse.py` compares #115 with #115: the window against the window whose compiled body it carries. A callee that more than ten source
windows share is not counted as a witness.

| Rows | vaults | staking |
| --- | ---: | ---: |
| a text or constant agrees | 8 | 104 |
| some texts agree, some differ | 0 | 14 |
| the row's own compiled content agrees | 0 | 2 |
| a specific callee agrees | 3 | 18 |
| a specific callee agrees, another differs | 1 | 2 |
| texts or data differ, none agrees | 3 | 3 |
| callees differ, no text or specific callee agrees | 0 | 5 |
| only general callees agree | 0 | 0 |
| no witness: only shape | 0 | 4 |
| not comparable | 0 | 0 |

The lines from "texts or data differ" on have no witness besides the shape. "Differ, none agrees" means that the window is another
instance than the source it carries: the code shape is right, the type or the text is not. Addresses and both contents are in [reuse.tsv](reuse.tsv).
Rows whose text belongs to another instance: 0x2771420, 0x36cbdb0 and 0x593f610 carry a body whose field is `usd`, #115 has `wei`;
0x53d4ab0 carries a body that names `Decibps`, #115 has `CSigner`. The vaults formatters 0x292dd30, 0x44dc290 and 0x4d9c2d0 carry the generic
formatter of `Failed to parse the request body as JSON`; RE-010-i3925-vaults-seq-expected compiled that formatter for VaultRelationship later,
but its object keeps only code bytes, so the text itself stays open here. "No witness" rows are not shown to be wrong, only not confirmed.

## Method

1. `origin.py` walks a row back through `prior_candidate` and the exact-copy records to the packets whose compiled body it carries.
   Changed here: the components of `components.txt`, and the rows that an inventory counts.
   Every field classed "differs", and every "never compiled" one, rests on **reading the harness source**, not on a new object: either the
   placeholder harness or [by_source.tsv](by_source.tsv), which names window, field, the text in the source, the file and the reason.
2. `records.py` reads what packets recorded about their own objects. Values decoded from #115 are not used as compiled content. Added here:
   more record forms, the census verdicts, and the texts of the placeholder harness, which are read in its `main.rs`.
3. `node.py` (unchanged) compares with #115 at the address the operand reaches.
4. `audit.py --collect` joins them. `evidence.json.xz` keeps the compiled content of every field, so `--check` needs no compiler.
   Added here: an operand may reach past the start of a recorded object, and an instruction may read only the first 4 or 8 bytes of it.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-five-operand-audit/audit.py --check    # classes again from content and #115, controls
python3 -B research/work-items/RE-001-node115-five-operand-audit/reuse.py            # the reuse table, known wrong copies
python3 -m unittest tests/test_five_operand_audit_115.py
```

[offline.log](offline.log) is the output of the first two. Controls: a changed byte, a run of one letter, an address moved by one, a changed
jump table entry, Location line, word or pointed-to text is refused in every equal field it can be applied to.

## Limits

- **6,732 of 10,449 fields are not recorded and stay open.** The packets with the most of them:
  RE-008-alt-staking-decoders (779),
  RE-008-alt-vote-trackers (577),
  RE-008-alt-state-type-decoders (484),
  RE-010-alt-trading-state-json-decoders (443),
  RE-008-alt-epoch-records (384),
  RE-008-alt-oracle-hip3-template (194),
  RE-008-staking-buffered-profile (190),
  RE-001-node115-staking-epoch-default (165),
  RE-002-node115-harness-rematch-01 (134),
  RE-002-node115-serde-monomorph-census (116).
- "Never compiled" can only be found where a packet kept its content or its placeholder source was read. A placeholder in a harness of another
  packet would still be among the open fields.
- Calls and GOT operands are not part of this audit.
- A recorded content is only as good as the packet that wrote it down.
- An equal content does not prove which component owns a function.
