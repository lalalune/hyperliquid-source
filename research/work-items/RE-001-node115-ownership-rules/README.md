# RE-001 #11362 · One set of owner rules for foundation, assets, vaults, l1-shared and staking

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never run. ELF VAs of `.text` functions.
Issues: #11362 (owners), #3906, #3908, #3925, #3914, #3928.

**This moves no window, matches no bytes and changes no gate.** The five components counted the same kind of function in different ways. The [rules](rules.md) give one answer per kind, and
[effects.tsv](effects.tsv) applies them to 13,561 functions at registry commit `619f74b4b6`. An owner here is a filing decision. It is not proof that a body matches or that an operand is right.

| File | Content |
| --- | --- |
| [rules.md](rules.md) | the rules, the type steps and the single decisions |
| `effects.tsv` | one row per function: owner on main, owner under the rules, rule, strength, change, window, scope, lead, answer of the first version, first 12 digits of the SHA-256 of the body, evidence |
| `travelling-lines.tsv` | the 179 source lines that travel into other code, with the counts behind it |
| `types.tsv` | the 20 types whose owner was decided again; `published` = corrected in `type-owners.tsv` |
| `equal-body-conflicts.tsv` | 13 groups of equal bodies whose best answers contradict each other |
| `check.py`, `offline.log` | checks of the tables and of the target, and the raw run |

## Effect

Functions / bytes of rows that change owner. **These are reassignments, almost all of code that already has a window. They are not progress**, and moving them changes no total of the node.

| component | in, with a window | in, without | out | in, needs the peer session | out, needs the peer session | stays only by R7 or another weak rule | lead here, other owner now |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| foundation | 244 / 211,667 | 25 / 92,638 | 1,126 / 379,519 | 76 / 52,263 | 43 / 124,748 | 2,064 / 1,837,183 | 206 / 159,834 |
| assets | 190 / 100,116 | 5 / 12,673 | 96 / 136,698 | 17 / 7,586 | 56 / 48,630 | 417 / 296,792 | 79 / 87,747 |
| vaults | 72 / 86,919 | 0 / 0 | 32 / 11,946 | 45 / 73,943 | 3 / 2,350 | 40 / 29,868 | 3 / 1,857 |
| l1-shared | 273 / 546,070 | 18 / 90,650 | 15 / 16,422 | 33 / 33,631 | 13 / 27,412 | 123 / 108,447 | 50 / 68,333 |
| staking | 165 / 310,554 | 5 / 14,579 | 73 / 40,134 | 54 / 28,388 | 53 / 24,216 | 144 / 84,473 | 0 / 0 |

"In" and "out" count untagged rows of the component; most of what leaves foundation goes to `foundation/rust-core` as drop glue. "Peer" is transport, bridge, fees or action-wire: another session
owns them, and 679 rows (811,355 B) wait for its yes or are already agreed with it.

All 1,292 functions without a window are in the table: 232 (1,521,297 B) get an owner, 218 (720,853 B) a lead, 842 (2,270,959 B) nothing.

## What the review found, and the answer

An independent reviewer tried to refute the first version of the rules. Each point was checked again in #115.

| # | Point | Answer |
| --- | --- | --- |
| 1 | Derived code: `0x2d1ee60` missing, `0x4773b90` and `0x529bdc0` wrong | **Right, corrected.** `0x2d1ee60` is an equal body of `0x38bcf50` and goes with it. `0x4773b90` is transport. `0x529bdc0` writes the variants `usdtUsdcPx` and `nativePx`; the price kind they name has readers under risk, the element type is not known, so main stays |
| 2 | Type steps: `VoteGlobalVaultModification` bracketed on one side only; `Exchange`, `ExchangeMisc`, `Locus` excluded as holders in one rule and used in another | **Right, corrected.** One of three units has vaults on both sides. Now probable, by the table, and it waits for action-wire. The other rule (R6) decides nothing any more, so the carriers are excluded everywhere. `Range`, `Point`, `EvmContract` and `RegisterAssetRequest` were checked, see below |
| 3 | One-key writers left in assets, vaults and fees, about 210 more elsewhere | **Right, corrected.** 766 one-key writers (126,163 B), one answer in every component. 237 of them were missed before. Three 500-byte vaults writers are not in the group: they write the value too |
| 4 | Five bodies are not drop glue; others missing | **Right, corrected.** The label is no longer used. A body test passes 1,991 functions, and 62 are equal bodies of those (together 548,165 B). It rejects the five, and 16 more of the first version: hand-written destructors that flush a record |
| 5 | `collect_seq` | **Right** for `0x529bdc0`, the other ten stand |
| 6 | 22 assets rows of R2b rest on travelling lines | **Right, corrected.** They keep the owner on main or stay undecided |
| 7 | R3 is a convention; `0x26ff830` passes `EvmKvsMsg` | **Right, corrected.** Probable at most, and not if the body shows another component. The 19 transport rows stay transport |
| 8 | Steps of RawSignatureTracker are weak | **Right, corrected.** They are leads |
| 9 | `0x2bef4a0` `0x54cb650` `0x54cb960` contradict a published decision; brackets without a limit | **Right, corrected.** They stay vaults: a proved receiver beats the place. Place is limited to 20,000 bytes and is only a lead, see *Measured* |
| 10 | The eight BOLE bodies | **Decided:** the path rule for all eight. It is the rule RE-001-node115-open-lead-rulings and RE-001-node115-function-owners already use. The four neighbours without the line stay on main |
| 11 | "Only one component uses it" | **Right.** Callers never change an owner now |
| 12 | 116 undecided rows hold own lines; 880 functions missing | **Right, corrected.** 52 of the undecided rows get an owner by their own line. The missing functions are added |
| 13 | 37 groups of equal bodies with several owners | **Right.** Equal bodies are compared over the whole registry now; 138 rows rest on an equal body. 13 groups stay open (142 functions of 17 to 71 bytes) because their strong answers contradict each other: small generic bodies that stand for different types |

**Where I disagree.** (a) *The BOLE place.* The reviewer allowed "undecided for all" as well. Three of the eight stand among exchange functions, but no
function with `user_state.rs:239` holds an own line of another component, so by the measured rule the line does not travel. The rows are probable, not strong. (b) *Serde bodies with a library tag* are filed under the owner of the type although most
have a window already. That is reassignment, as the reviewer says, but it is what the rule of RE-001-node115-function-owners asks for, so it stays.
(c) *Published rulings by place:* RE-001-node115-open-lead-rulings calls 93 bracketed rows strong. Its own limits section says that a module is not a component. They are leads here.

## Measured

On #115 at the same commit. The samples come from the registry and are not independent of it.

| Sign | Result | Use |
| --- | --- | --- |
| own line, no file of the function travels | 332 of 333 agree with the registered first-party owner | R5a strong |
| own line, but its file travels | 185 of 185 | R5a probable; six rows contradict a published reading and are undecided |
| place, tested on functions that hold own lines | 302 of 306 name the right *module path* | |
| place, against the registered owner of functions without own lines | 226 of 365 agree among first-party ones; library code comes on top | R5 is a lead |
| two-sided order of the *writers* of settled types | 565 of 623 | T2 alone probable |
| two-sided order of *readers* | about 80% | not used |
| one owner of all holders, against `type-owners.tsv` | 132 of 215; 10 of 17 for types with a source file | T3 alone probable |

## Types

`EvmContract`: writers between `TokenSpec` and `Aqav2TokenInfo` in three units, held by `TokenInfo`: assets. `MarginMode`: two of three units and two assets holders: assets. `NodeMetadata`: a body in the base part, and held
by a base type: foundation. All other new answers have one sign and are leads. `Range` and `Point` have no two-sided writer; the evidence is that only `Hyperliquidity` holds them. `RegisterAssetRequest` stands among
action-wire writers, but the gap is too wide for the rule; its only holder is an action-wire type.

Six rows are corrected in `type-owners.tsv`: `EvmContract`, `MarginMode`, `NodeMetadata` (basis `reviewed`), `GrowthMode`, `Share`, `UniqueKeyState` (basis `split`). The old answers are in `type-rulings.tsv` there.
Six more are right by these rules but **not corrected**, because landed packets of other lanes rebuild their tables from the old row and their tests would fail: `ValueState`, `QuorumStatus`, `Range`, `Point` (l1-shared),
`ErrDurGuard` (foundation), `DeployerState` (exchange). They should be corrected together with those packets. Eight types involve a peer component and keep the old row. All 20 are in `types.tsv`.

## Not checked

- No body was compared with a source, and no operand was checked.
- Rows with scope `other` (2,643 functions) show the rules outside the five lists. Their lists of drop glue and one-key writers come from the body tests, which start from labels: a function without a telling label is missed.
  The 2,413 of them that would change owner or have none are a proposal, not a request.
- The drop glue test trusts the label of a library callee that says it releases memory. It was not opened further.
- Rows with a library tag on main are listed only where one of the five inventories claims them or they show a type.
- 2,064 foundation rows and 724 rows of the other four stay only because main has them there. They prove nothing about ownership.
- 156 functions of other components have a label on main that names an ordered map. They stay, with the lead foundation; the bodies were not read.
- Order for the release types (`HotfixArgs`, `HotfixMetadata`, `VisorMetadata`, `NodeArtifact`, `PublisherBinaryMetadata`): their bodies stand in the base part; no second sign was looked for.
- `effects.tsv` was made with scratch scripts from the decoded target and the five inventory packets. `check.py` checks what is listed, it does not derive the table again.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-ownership-rules/check.py --target   # output: offline.log
python3 tools/run_tests.py --only tests/test_ownership_rules_115.py
```

`check.py` tests that no weak row, place or caller changes an owner, that peer rows are marked, that `types.tsv` and `type-owners.tsv` agree, and that no own line is a travelling line. With `--target` it also tests the
SHA-256 of the target, the bytes of every listed body, that the cited lines are loaded by the function (through the `Location` records), and that drop glue has no argument besides a pointer and its length, few stores and no first-party
line. The callee part of the drop test is not repeated. Python 3 with capstone 5.0.7.
