# RE-001-node115-five-operand-audit: do the compiled objects of five components hold what the node holds?

- Components: `vaults` (#3925), `staking` (#3928), `assets` (#3908), `l1-shared` (#3914), `foundation` (#3906). Part of each; no issue is finished by this.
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

Registry of commit 85b70f68ba: 9,895 windows, 42,920 data operands.

| Windows | vaults | staking | assets | l1-shared | foundation |
| --- | ---: | ---: | ---: | ---: | ---: |
| registered | 236 | 736 | 1,021 | 585 | 6,572 |
| by inventory | 59 | 261 | 182 | 198 | 45 |

*Registered*: first-party rows tagged with the component. *By inventory*: rows tagged otherwise (another component, or a dependency) that
the binary inventory of the component counts as its own. Rows labelled as another extent are no match and are left out.

## Result

Fields per component and class. In brackets: windows with at least one such field, so one window can be in several lines.

| Class: fields (windows) | vaults | staking | assets | l1-shared | foundation |
| --- | ---: | ---: | ---: | ---: | ---: |
| equal | 1,035 (145) | 2,424 (372) | 1,608 (324) | 1,731 (198) | 8,128 (2,740) |
| differs | 15 (7) | 77 (42) | 4 (2) | 294 (90) | 3 (3) |
| never compiled | 15 (15) | 35 (35) | 36 (36) | 18 (18) | 0 (0) |
| not recorded in the evidence | 1,454 (171) | 5,278 (602) | 6,197 (829) | 5,161 (574) | 9,039 (2,836) |
| only a path or line difference | 42 (14) | 74 (32) | 69 (33) | 8 (7) | 175 (120) |
| all fields | 2,561 | 7,888 | 7,914 | 7,212 | 17,345 |

*Not recorded in the evidence* means that no packet kept the compiled content and no build was made here to look: **open, not a pass**.
*Only a path or line difference*: both sides are a panic `Location` or a source path. Every field is in `findings.tsv.xz`; those that are
neither equal nor open are in [notable.tsv](notable.tsv). [counts.json](counts.json) has the numbers per scope and the open fields per packet.

| Whole windows | vaults | staking | assets | l1-shared | foundation |
| --- | ---: | ---: | ---: | ---: | ---: |
| windows | 295 | 997 | 1,203 | 783 | 6,617 |
| no operand that reaches data | 20 | 127 | 107 | 110 | 2,082 |
| every data operand equal | 89 | 237 | 214 | 81 | 1,639 |
| not settled | 186 | 633 | 882 | 592 | 2,896 |

"Equal" rests on what packets wrote down about their own objects. **No harness was compiled again for this audit**, unlike in the reference packet:

| Basis of "equal" | vaults | staking | assets | l1-shared | foundation |
| --- | ---: | ---: | ---: | ---: | ---: |
| record | 582 | 1,523 | 898 | 384 | 5,071 |
| read in harness source | 21 | 7 | 65 | 21 | 0 |
| only the verdict kept | 304 | 574 | 417 | 1,079 | 1,809 |
| end of path or no path | 124 | 139 | 143 | 190 | 1,200 |
| placed | 4 | 181 | 85 | 57 | 48 |

- `record`: a packet that the row cites had written the compiled content down, and it is compared with #115 again here.
- `read in harness source`: the text stands in the harness source at the place that the packet names; no object was kept or compiled to show it.
- `only the verdict kept`: that packet compared the contents itself and kept only its answer, or its census refuses a window with another
  constant or jump table. This is weaker: it repeats what the packet says.
- `end of path or no path`: a Location whose line and column agree, but the packet kept only the end of the path, or only its length.
- `placed`: a data packet rebuilt a harness and kept the object that this field reaches. It keeps equal objects only, so it can only confirm.

### Contents that are wrong or only stand-ins

No field differs among the contents that packets recorded about their own objects. The following 497 fields came to light by **reading the
harness sources**: 393 differ, 104 have only a placeholder ("never compiled"). They are typed out in `notable.tsv` with address, offset and
both contents. These are texts that an error message prints, or field names of the same length; the instructions around them are not affected.
A text is only called different if the harness does not have the name of #115 at all, or if the packet names the compiled function itself.

| fields | component | harness | text in the harness | text in #115 |
| ---: | --- | --- | --- | --- |
| 114 | l1-shared | RE-008-alt-vote-trackers | `struct VoteTrackerInner with 3 elements` | `struct RawSignatureTracker with 3 elements` |
| 90 | l1-shared | RE-007-node115-dex-registry-identity-batch-9 (rows of RE-002-node115-harness-rematch-01) | the same | the same |
| 30 | l1-shared | RE-010-alt-trading-state-json-decoders | the same | the same |
| 15 | l1-shared | RE-008-alt-global-votes | the same | the same |
| 6 | l1-shared | RE-001-node115-vendored-p05-json-access (rows of the two p07 second-band packets) | the same | the same |
| 92 | all but foundation | RE-005-node115-wave20-serde-core-census | generic records `struct S1`, `struct S2`, `struct S3` | UniqueKeyState (24), EpochValues (12), EpochDelegation (9), Range, ValidatorHardPolicy, ValidatorState, TotalWithdrawal, Ownership, ParentVaultState (6 each), UsdcNtlScaleSerde, Vote (4 each), MultiSigTracker (3) |
| 22 | staking | RE-008-alt-epoch-records, RE-010-alt-trading-state-json-decoders | StakingLink variants `Requested`, `Linked`, `Staker`; `struct LockedWei` | StakingLink variants `StakingUser`, `TradingUser`; `struct Delegation` |
| 12 | staking | RE-008-alt-global-votes | `struct EpochVote with 4 elements` | `struct ActionTracker with 4 elements` |
| 6 | staking | RE-008-alt-staking-decoders | `struct Withdrawal with 2 elements` | `struct CWithdrawal with 2 elements` |
| 3 | vaults | RE-011-i3921-info-api-json-serializers-wave2-115 | `PortfolioLinkStatus` | `VaultRelationship` |
| 3 | foundation | RE-012-node115-stream-c-byte-matches (rows of the wave 4 consolidation) | `struct AlertConfig` | `struct ErrDurGuard` |
| 63 | assets 36, l1-shared 18, vaults 9 | RE-001-node115-first-party-debug-wave1-census | a run of `x` of the right length | the type names of 63 `Visitor::expecting` functions |
| 41 | staking 35, vaults 6 | RE-005-node115-wave20-serde-json-b-census (40), RE-009-i3923-abci-rmp-serde-wave12 (1) | a synthetic key of the right length | `validator_to_profile`, `user_states`, `native_token_reserve` and others |

For StakingLink the harness has none of the two names, so the text differs whichever variant was paired; the pairing itself is not recorded.
83 further fields are only **hints** and stay in "not recorded": #115 has a name there that no source file of the packet contains
(`by_source.tsv`, kind `absent`). They were not followed to the compiled function.

Correction: the first version of this packet (vaults and staking only) already listed 15 l1-shared fields of
RE-008-node115-vendored-p02-decoders (0x17f5f80, 0x2f7b110, 0x47cbfd0) in `by_source.tsv` as VoteTrackerInner. That was wrong: the paired
symbol names `rows::RawTracker`, whose record is RawSignatureTracker as in #115. They are counted as equal by source here. No number of
vaults or staking depended on it.

Nothing is repaired in this packet. One small build could repair the 66 `Visitor::expecting` functions (63 of `x`, 3 ErrDurGuard); it had not run
when this was written. The other fields need the harnesses named above to be built again with the names of #115.

### Bodies used for more than one window: 949 rows

`reuse.py` compares #115 with #115: the window against the window whose compiled body it carries. A callee that more than ten source
windows share is not counted as a witness.

| Rows | vaults | staking | assets | l1-shared | foundation |
| --- | ---: | ---: | ---: | ---: | ---: |
| a text or constant agrees | 8 | 104 | 71 | 89 | 188 |
| some texts agree, some differ | 0 | 14 | 23 | 0 | 2 |
| the row's own compiled content agrees | 0 | 2 | 2 | 0 | 0 |
| a specific callee agrees | 3 | 18 | 9 | 10 | 117 |
| a specific callee agrees, another differs | 1 | 2 | 2 | 8 | 66 |
| texts or data differ, none agrees | 3 | 3 | 40 | 3 | 72 |
| callees differ, no text or specific callee agrees | 0 | 5 | 7 | 27 | 36 |
| only general callees agree | 0 | 0 | 1 | 0 | 3 |
| no witness: only shape | 0 | 4 | 0 | 0 | 6 |
| not comparable | 0 | 0 | 0 | 0 | 0 |

The lines from "texts or data differ" on have no witness besides the shape. "Differ, none agrees" means that the window is another
instance than the source it carries: the code shape is right, the type or the text is not. Addresses and both contents are in [reuse.tsv](reuse.tsv).
The largest groups without a witness are newtype readers of 25 bytes that hand a type name to a shared function: the shape is the same for
every type, and the carried body names another one. In assets: PerpCoin (carried: Discount), TokenName (ScaledVlm), Share (Token), Token
(Share), ReserveIndex (Hip3Deployer), Pdi (Oid). In foundation: UnvalidatedVec and UnvalidatedSet (SettledOutcome), SideMap, CSigner and
NRounds (Address), SystemNonce, RawLeverage and MaxLeverage (Unvalidated), Perp, Boms and Spot (User or Time), Cloid and Token (Nonce),
NRounds (Decibps). In l1-shared: FpDecimal (ScaledVlm), NRounds (Decibps). In staking: CSigner (Decibps), and `wei` where the carried body has `usd`.
These rows are matches of the shape only; the type that their label or #115 names was not compiled for them. The vaults formatters 0x292dd30,
0x44dc290 and 0x4d9c2d0 carry the formatter of `Failed to parse the request body as JSON`; RE-010-i3925-vaults-seq-expected compiled that
formatter for VaultRelationship later, but its object keeps only code bytes, so the text itself stays open here.
"No witness" rows are not shown to be wrong, only not confirmed.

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

- **27,129 of 42,920 fields are not recorded and stay open.** The packets with the most of them:
  RE-008-alt-vote-trackers (1,526),
  RE-002-node115-elf-json-small-map (1,463),
  RE-010-alt-trading-state-json-decoders (1,119),
  RE-008-alt-staking-decoders (856),
  RE-008-alt-state-type-decoders (643),
  RE-002-node115-harness-rematch-01 (609),
  RE-008-alt-global-votes (537),
  RE-008-alt-epoch-records (527),
  RE-001-node115-first-party-serialize-wave3-census (506),
  RE-008-alt-oracle-hip3-template (505).
- "Never compiled" can only be found where a packet kept its content or its placeholder source was read. A placeholder in a harness of another
  packet would still be among the open fields.
- Calls and GOT operands are not part of this audit.
- A recorded content is only as good as the packet that wrote it down.
- An equal content does not prove which component owns a function.
