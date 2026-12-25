# RE-001 #11362 · One set of owner rules for foundation, assets, vaults, l1-shared and staking

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never run. ELF VAs of `.text` functions.
Issues: #11362 (owners), #3906, #3908, #3925, #3914, #3928.

**This moves no window, matches no bytes and changes no gate.** The five components counted the same kind of function in different ways. The [rules](rules.md) give one answer per kind, and
[effects.tsv](effects.tsv) applies them to 13,561 functions. The rules were first applied at registry commit `619f74b4b6`; the owners on main are those of `2b81534c5c`. An owner here is a filing decision. It is not proof that a body matches or that an operand is right.

| File | Content |
| --- | --- |
| [rules.md](rules.md) | the rules, the type steps and the single decisions |
| `effects.tsv` | one row per function: owner on main, owner under the rules, rule, strength, change, window, scope, lead, answer of the first version, first 12 digits of the SHA-256 of the body, evidence |
| `answers.tsv` | the answers to 1,024 owner changes that another session proposed: proposal, answer, owner under the rules, rule, strength, date, registry commit, body digest, reason |
| `travelling-lines.tsv` | the 179 source lines that travel into other code, with the counts behind it |
| `types.tsv` | the 39 types whose owner was decided again; `published`: `yes` = corrected in `type-owners.tsv` by this packet, `peer` = the other session put the same owner there, `same` = no change needed, `no` = the table still has the old owner |
| `equal-body-conflicts.tsv` | 12 groups of equal bodies whose best answers contradict each other |
| `check.py`, `offline.log` | checks of the tables and of the target, and the raw run |

## Effect

Functions / bytes of rows that change owner. **These are reassignments, almost all of code that already has a window. They are not progress**, and moving them changes no total of the node.

| component | in, with a window | in, without | out | in, needs the peer session | out, needs the peer session | stays only by R7 or another weak rule | lead here, other owner now |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| foundation | 244 / 211,667 | 18 / 84,939 | 1,128 / 387,336 | 76 / 52,263 | 13 / 21,238 | 2,062 / 1,849,552 | 204 / 157,413 |
| assets | 187 / 100,065 | 4 / 11,234 | 96 / 136,698 | 17 / 7,586 | 47 / 62,357 | 423 / 292,104 | 79 / 87,747 |
| vaults | 68 / 56,467 | 0 / 0 | 35 / 12,021 | 22 / 5,043 | 3 / 2,350 | 40 / 29,868 | 3 / 1,857 |
| l1-shared | 274 / 546,421 | 18 / 90,650 | 14 / 14,866 | 28 / 29,272 | 1 / 25 | 124 / 122,501 | 48 / 53,928 |
| staking | 165 / 310,554 | 4 / 6,497 | 71 / 39,594 | 40 / 22,057 | 30 / 11,734 | 144 / 84,473 | 0 / 0 |

"In" and "out" count untagged rows of the component; most of what leaves foundation goes to `foundation/rust-core` as drop glue. "Peer" is transport, bridge, fees or action-wire: another session
owns them, and 567 rows (631,066 B) wait for its yes or are already agreed with it. The table counts what is still to move: 132 rows were settled on main since the first version, as the rules say.

Of the 1,292 functions that had no window at `619f74b4b6`, 1,140 (4,168,052 B) have none today: 207 (1,423,706 B) get an owner, 207 (686,464 B) a lead, 726 (2,057,882 B) nothing.

## What the review found, and the answer

An independent reviewer tried to refute the first version of the rules. Each point was checked again in #115.

| # | Point | Answer |
| --- | --- | --- |
| 1 | Derived code: `0x2d1ee60` missing, `0x4773b90` and `0x529bdc0` wrong | **Right, corrected.** `0x2d1ee60` is an equal body of `0x38bcf50` and goes with it. `0x4773b90` is transport. `0x529bdc0` writes the variants `usdtUsdcPx` and `nativePx`; the price kind they name has readers under risk, the element type is not known, so main stays |
| 2 | Type steps: `VoteGlobalVaultModification` bracketed on one side only; `Exchange`, `ExchangeMisc`, `Locus` excluded as holders in one rule and used in another | **Right, corrected.** One of three units has vaults on both sides. Since decided by T3: action-wire, probable, see *Types*. The other rule (R6) decides nothing any more, so the carriers are excluded everywhere. `Range`, `Point`, `EvmContract` and `RegisterAssetRequest` were checked, see below |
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
| 13 | 37 groups of equal bodies with several owners | **Right.** Equal bodies are compared over the whole registry now; 138 rows rest on an equal body. 12 groups stay open (127 functions of 17 to 71 bytes) because their strong answers contradict each other: small generic bodies that stand for different types |

**Where I disagree.** (a) *The BOLE place.* The reviewer allowed "undecided for all" as well. Three of the eight stand among exchange functions, but no
function with `user_state.rs:239` holds an own line of another component, so by the measured rule the line does not travel. The rows are probable, not strong. (b) *Serde bodies with a library tag* are filed under the owner of the type although most
have a window already. That is reassignment, as the reviewer says, but it is what the rule of RE-001-node115-function-owners asks for, so it stays.
(c) *Published rulings by place:* RE-001-node115-open-lead-rulings calls 93 bracketed rows strong. Its own limits section says that a module is not a component. They are leads here.

## Answers to the session of action-wire, fees, bridge and transport

That session proposed 1,024 owner changes in two rounds. Each got an answer from the rules above, then a second reader tried to refute the answers.

| Round | agree | no | strong | probable |
| --- | ---: | ---: | ---: | ---: |
| 1 (468) | 212 | 256 | 345 | 123 |
| 2 (556) | 551 | 5 | 366 | 190 |

The rules decide for both sides alike. 165 of the 256 refusals of round 1 are drop glue and other library shapes that a component claimed; the same rule gives 462 rows of round 2
to foundation, against action-wire, fees, bridge and transport. An agreed row moves nothing here: the session that proposed it lands it. `owner_on_main` was read again at `2b81534c5c`; no answered function had changed its owner.

**Probable only**, 313 rows:

- 122 rows of drop glue. In nearly all of them a library type does more in its `Drop` than release memory: it closes a socket, wakes its waiters, releases a timer or the scheduler. In a few the last step is a call through a
  runtime table (`bytes::Bytes`) that cannot be opened.
- 9 library bodies: six one-key writers that also build the iterator of the value, and three ABI encoders.
- 19 foundation rows by type, where the body shows the type only in part or passes on a name it was given.
- 163 rows by type, almost all by T3 alone (139 of them action-wire). T3 agreed with the reviewed table in 132 of 215 cases, see *Measured*. Several go against a reviewed row of `type-owners.tsv`; `types.tsv` lists them.
- Of these, the five refusals of round 2 (`0x289ae20` `0x289b1a0` `0x3669b70` `0x36784f0` `0x3678c30`) say that `QuorumStatus` is l1-shared. That rests on T3 alone: only `UniqueKeyState` holds it, and only `RawSignatureTracker` holds that one.

The four ABI encoders `0x4302cd0` `0x44e82d0` `0x44e8f00` `0x44e96a0` are strong, because their field offsets fit a tuple and not a derived struct (rustc 1.95.0 keeps the last field of a tuple last). A hand-ordered
`repr(C)` struct is not excluded. For the three sister encoders `0x44e6980` `0x44e6c40` `0x44ea040` both layouts agree, so they stay probable.

A reason is printed as it was given: where it says that `effects.tsv` or the type table has another owner, it speaks of the version before this one.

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

Decided on 2026-12-25, after the first version: `RegisterAssetRequest` and `RegisterAssetRequest2` are two types, both action-wire. `AssetWire`, `OrderWireSerde` and `OrderTypeWire` are action-wire: every holder is; the file name
`order_wire.rs`, which spoke for orderbook, does not occur in #115. `VoteGlobalVaultModification` is action-wire. These have one sign each and are probable. `Relationships` is orderbook and `VaultSpotMode` vaults, both strong.
The version before had `Relationships`, `AssetWire` and `VoteGlobalVaultModification` wrong; 33 rows are corrected, and so are three writers of `RegisterAssetRequest2` that it had left on main (`0x28dd760` `0x28ddb10` `0x53a7350`).
`slice1-type-settlements.tsv` of RE-001-node115-function-owners names another owner for two types: orderbook for `OrderTypeWire` and foundation for `ValueState`. This packet does not settle that with its author.
For `Relationships` the T2 sign is not clean: writers of `OrderTypeWire`, a wire type, stand in the same gap. T3 does not depend on it.

Seven rows are corrected in `type-owners.tsv`: `EvmContract`, `MarginMode`, `NodeMetadata`, `Relationships` (basis `reviewed`), `GrowthMode`, `Share`, `UniqueKeyState` (basis `split`). The old answers are in `type-rulings.tsv` there.
Six more are right by these rules but **not corrected**, because landed packets of other lanes rebuild their tables from the old row and their tests would fail: `ValueState`, `QuorumStatus`, `Range`, `Point` (l1-shared),
`ErrDurGuard` (foundation), `DeployerState` (exchange). They should be corrected together with those packets. Five types with a peer component have the same owner there by now (`peer`). Nineteen more touch a peer component and
keep the old row until the session that owns it corrects them. All 39 are in `types.tsv`.

## Not checked

- No body was compared with a source, and no operand was checked.
- Rows with scope `other` (2,727 functions) show the rules outside the five lists. Their lists of drop glue and one-key writers come from the body tests, which start from labels: a function without a telling label is missed.
  The 2,273 of them that would change owner or have none are a proposal, not a request.
- The drop glue test trusts the label of a library callee that says it releases memory. It was not opened further.
- Rows with a library tag on main are listed only where one of the five inventories claims them or they show a type.
- 2,062 foundation rows and 731 rows of the other four stay only because main has them there. They prove nothing about ownership.
- 155 functions of other components have a label on main that names an ordered map. They stay, with the lead foundation; the bodies were not read.
- Order for the release types (`HotfixArgs`, `HotfixMetadata`, `VisorMetadata`, `NodeArtifact`, `PublisherBinaryMetadata`): their bodies stand in the base part; no second sign was looked for.
- T3 was walked for the types in `types.tsv` and for the types of the answered functions. The other T4 types in `effects.tsv` were not walked through their holders; the rule may change some of them.
- The holder walk stops at the first body that shows a type. It is a sign, not a proof.
- Not every answered body was read by hand: one of each of the 159 drop glue shapes of round 2, one of each writer shape, the skeleton of its 42 groups by type, and a seeded sample of 40. Very long bodies were read in part.
- The callee test of drop glue follows direct calls, code pointers and tables. A call through a runtime vtable (waker, `bytes::Bytes`) cannot be followed.
- Equal bodies of the answered functions that are not in these tables (110 found, 44 of them under another component) have no row yet. They get the same answer by the rule; the two `QuorumStatus` readers `0x288a160` and `0x535af40` are such a case.
- The bracket gaps quoted for writers in the reasons were not measured again, except those of `Relationships` (9,302 and 10,216 bytes from the end of the last `Level` writer).
- Functions registered since the first version keep the owner that main gave them (rule R7) if the first version had no answer: 127 rows, weak. Whether they match was read from the label and comparison mode of the window, not measured.
- `effects.tsv` was made with scratch scripts from the decoded target and the five inventory packets. `check.py` checks what is listed, it does not derive the table again.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-ownership-rules/check.py --target   # output: offline.log
python3 tools/run_tests.py --only tests/test_ownership_rules_115.py
```

`check.py` tests that no weak row, place or caller changes an owner, that peer rows are marked, that `types.tsv` and `type-owners.tsv` agree, that no own line is a travelling line, that a row by a type of `types.tsv` has its
owner, and that `answers.tsv` agrees with `effects.tsv`. With `--target` it also tests the
SHA-256 of the target, the bytes of every listed or answered body, that the cited lines are loaded by the function (through the `Location` records), and that drop glue has no argument besides a pointer and its length, few stores and no first-party
line. The callee part of the drop test is not repeated. Python 3 with capstone 5.0.7.
