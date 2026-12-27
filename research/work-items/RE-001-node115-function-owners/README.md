# RE-001-node115-function-owners: who owns each function of node #115

- Component ID: all 23 components, the vendored crates and the Rust sysroot (issue #11362)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Registry commit the tables were built from: `e78dd1f76b794a41b3b77e5f25d9bcb765a0904c`
- Claim status: ownership inference with measured accuracy. "Proved" names the rule class below. It is not a proof of source identity.
- Scope: all 135,313 `.text` frame records (82,661,417 bytes). The tables register, move and withdraw nothing; the reviewed moves are under *Moves made after review*. No gate is requested.

| Class | Functions | Bytes | Functions no window compares | Bytes of those |
| --- | ---: | ---: | ---: | ---: |
| proved | 109,206 | 59,900,397 | 1,201 | 4,534,573 |
| lead | 23,757 | 21,244,610 | 10,905 | 13,572,806 |
| unknown | 2,350 | 1,516,410 | 1,983 | 1,461,003 |

Most proved functions (95,822) are registered windows whose label already carries a symbol. That rule trusts the
registry: it was not checked again here and has no hold-out score. The classes answer "whose code is this", not "does it match".

## Reproduce

Python 3 with capstone 5.0.7, the target at `artifacts/node/115/hl-node`, full Git history (the registry is read with `git show`).
The binary is read as data and never run.

```sh
cd research/work-items/RE-001-node115-function-owners
python3 type_table.py e78dd1f76b   # type-owners.tsv
python3 owners.py --check          # rebuilds every table below and the hold-out, and compares them
python3 suspects.py --check        # suspects, tracker-serializers, largest, gaps
python3 label_review.py --check    # label-review.tsv
python3 blind.py --check           # blind.tsv, blind-promoted.tsv
```

The first run decodes all functions (about two minutes) into the ignored `work/` folder. `owners.py --commit <commit>` rebuilds the tables for a newer registry.
`owners.tsv.gz` is in Git LFS and still holds the rows from before the *Sysroot impls* correction; `owners-patch.tsv` holds the 2,610 rows that
differ (2,576 from the *Sysroot impls* correction and 34 out-of-scope rows removed from `serialization` by honoring the inventory `scope` column). `owners.stored('owners.tsv')` joins them, and `--check` and the other scripts read that. A script that opens the `.gz` alone sees the old rows.

| File | Content |
| --- | --- |
| `owners.tsv.gz` | one row per function: class, owner, rule, evidence, registered owner, inventories. `compared`: 0 no window, 1 a window starts here, 2 a window overlaps |
| `owners-patch.tsv` | the rows of `owners.tsv.gz` that the *Sysroot impls* correction changed, in full |
| `blind.tsv`, `blind-promoted.tsv` | each rule scored on functions registered after the table was built, and the functions that correction moved to proved |
| `type-owners.tsv` | 533 types named by serde strings, their owner and its basis |
| `type-rulings.tsv` | 39 later rulings on rows of `type-owners.tsv`, with the old answer |
| `per-owner.tsv` | functions, bytes and compared share per component, crate, sysroot and native library |
| `dex-registry-inventory.tsv` | the missing inventory, with class and rule per row |
| `double-claims.tsv` | functions that two or more inventories list |
| `proposed-moves.tsv` | windows whose registered owner is contradicted |
| `payload-evidence.tsv` | the action payload types, the type-naming callers of their decoders, and the direct callers of those decoders |
| `label-review.tsv` | for each `label and component disagree` window, whether its own code names the label's type |
| `move-review.tsv`, `move-review-2.tsv`, `moved-windows.tsv` | the reviewed moves and every window moved |
| `suspects.tsv`, `tracker-serializers.tsv`, `largest.tsv`, `gaps.tsv` | the functions named in the issue, and the largest uncompared ones |
| `summary.json`, `offline.log` | totals with hold-out scores, and the raw run |

## Rules, in the order they are applied

The first rule that answers decides.

- `own-type`: a derive string of the function ("struct T with N elements") names a type whose owner is settled (`type-owners.tsv`).
- `registered-symbol`: registered window; its label holds a mangled or qualified name, read by `labels.py`.
- `registered-component`: registered window; its label names a type or path of the component it is registered under.
- `own-location`: first-party panic Locations of exactly one component, none from a file that travels (see below).
- `crate-location`: library Locations of one crate, only from files that named the registered owner in 95% of five or more windows; never serde files.
- `drop-slot`: first slot of a vtable: compiler-made drop glue, filed under `sysroot:core`.
- `copy`: same masked bytes and same destinations as a proved function.
- `type-unsettled`: names a type whose owner is a guess (bases `split`, `pattern`, `layer` and `payload-part`).
- `registered-claim`: registered window whose label names nothing that can be checked.
- `masked-twin`: same masked bytes as an owned function, other destinations.
- `symbol-order`: both nearest named neighbours in address order share an owner.
- `inlined-location`: first-party Locations, but of several components or from a file that travels; the most frequent wins.
- `inventory`: only one mapped inventory lists it.
- `library-location`: other library Locations.
- `vtable-sibling`: other methods of its vtable share an owner.
- `callers-first-party`: all direct callers share one owner, a component.
- `callers-dependency`: all direct callers share one owner, a dependency.

**Own or inlined Location.** A panic Location shows whose source was compiled in, not whose function it is. A source file *travels* when the
functions that hold its Locations also hold Locations of two or more other components. This uses the target only, not the labels.
Utility files (`base/`, `global_constants/`, `l1/src/qtys/`, `l1/src/asset/`, the wire quantity file and the bincode fork) are always treated as
travelling. Only functions whose first-party Locations all come from files that do not travel, of one component, count as proved.

**Conventions.** Derived code belongs to the owner of the type. A function that holds T's derive string belongs to T's owner, also when the outer
symbol is a serde, rmp-serde or serde_json generic with T's visitor inlined. Library generics that name no first-party type stay with the library. Drop glue is
`sysroot:core`, as in most registered drop windows. `L1Map` and lock generics are foundation. The registry does not follow these conventions everywhere.

### Action payload types

`type_table.py` settles an action type by where its decoders sit in the binary, not by its name. For every decoder of the type (over 64 bytes) it walks up the
callers, through functions that name no type, to the nearest callers that name one. 13 functions call the decoders of 74 payload types
(`payload-evidence.tsv`, column `direct_callers_of_decoders`): they are the variant dispatch of the wire `enum Action`. They name no type themselves; one of them,
`0x2bd6140`, is registered as "Deserialize for Action", and two others, `0x2b817d0` and `0x2b84370`, as the serde `Box<T>` generic, with `Action` inlined.
Their nearest type-naming callers are always the decoders of both `DelayedAction` and `MultiSigPayload`, the two types that hold an `Action`.

- `payload`: every decoder of the type that has a type-naming caller is reached that way, and only that way. 79 types; owner action-wire.
  It overrides `pattern`, `split` and `reviewed`, never `file` or `path`. The check against source files: `UserOutcomeAction` and `VaultTransferAction`,
  whose own files are in `l1/src/action/`, pass the same test; `VoteGlobalAction`, also in `l1/src/action/`, is reached this way and also from `UniqueKeyState`.
  No observed action source file is outside `l1/src/action/`.
- `payload-part`: decoded only inside an action payload, an action-wire file type, or another part. 7 types; owner action-wire, as a lead, because a part
  can be defined in the component that uses it.

Of the 58 types the earlier tables kept as `pattern` (named like actions), 46 are `payload`, 6 are `payload-part` (`CValidatorAction`, `FinalizeEvmContractInput`,
`Hip3StarOperation`, `Hip3StarProxyOperation`, `LiquidateRequest`, `VoteEthDepositAction`), and 6 stay `pattern`: `ClaimRewardsAction` and
`TestnetReassessFeesAction` have no decoder with a type-naming caller, `OrderTypeWire` is decoded under `OrderWireSerde`, and `SetGossipPriority`,
`SetUsdcEvmContract` and `SetUsdcRouting` are reached from functions that name no type or from `UniqueKeyState` (which `VoteGlobalAction` shows can
also reach a real action). `DelayedActionId` is decoded inside `DelayedAction`
only; it is not an `Action` variant, so it stays `split`.

### Rows corrected on 2026-12-25

The rules of [RE-001-node115-ownership-rules](../RE-001-node115-ownership-rules/README.md) contradict some rows of `type-owners.tsv`. Seven are corrected. `type-rulings.tsv` gives the old and the
new answer and the evidence: `EvmContract`, `MarginMode` and `GrowthMode` are assets, `UniqueKeyState` l1-shared, `Share` exchange, `NodeMetadata` foundation, `Relationships` orderbook. At that time `EvmContract`, `MarginMode`, `Relationships` and
`NodeMetadata` had the basis `reviewed` and the other three `split`, a lead; for those of the 285 types below that changed on 2026-12-27. More types are decided in `types.tsv` of that packet but keep
the old row here, because the other side is transport, bridge, fees or action-wire, or because a landed packet rebuilds its table from the old row. The other tables of this packet (`owners.tsv.gz` and what is counted
from it) are from before the correction. `owners.py`
takes it back before it rebuilds them, so its input is the old table, row for row. `owners.py --check` still stopped on 2026-12-25 with "owners.tsv: the rebuilt table differs"; with the same input
the cause is not this correction, and it was not looked for. No window was moved.

### The basis `reviewed` (2026-12-27)

`reviewed` only means that the registered functions which name the type carry one component. We registered them, so it proves nothing about the owner. 285 of the types with this basis were
checked against #115 itself (types.tsv of RE-001-node115-ownership-rules): 23 have an owner by two signs or a line of a method, 85 by one sign, 177 by nothing. 34 of the 108 have a
row in `type-rulings.tsv` now, basis `binary` or `sign`; 7 of them get another owner. The other 74 keep the old row, because landed packets rebuild their tables from it: `AbciStateDe` `AddCrossScaledVlm` `Aqav2DailyInterestRecord` `Aqav2TokenInfo` `BoleAction` `CStaking` `CValidatorStake` `CValidatorStakes` `CValidatorState` `CWithdrawal` `CumFunding` `DailyScaledVlms` `Delegation` `Delegations` `DepositVoteStats` `DestinationAndUsd` `EpochDelegation` `EpochState` `EpochTracker` `EpochValues` `EthEventId` `EvmContract` `EvmEscrowLimits` `ExtraAgent` `FeeSchedule` `FinishedDeposit` `FirewallEntry` `GasAuctionChangeParams` `Half` `HardforkHashTracker` `LevelSummary` `Leverage` `MainAgent` `MarginTierSerde` `NRounds` `NodeMetadata` `OpenOrderTracker` `OraclePx` `OracleSnapshot` `OrderCore` `OutcomeTracker` `Ownership` `ParamsObject` `PerpAssetInfo` `Proposal` `QuestionSpec` `QuorumStatus` `RawRateCurve` `RegisterAssetRequest` `RegisterAssetRequest2` `ScaledAndRawVlm` `SetBole` `SettledOutcomeHistory` `SettledOutcomeSpec` `SettledQuestionSpec` `Signature` `SpotInfo` `SubAccountTracker` `Template` `TemplateRole` `TemplateTracker` `TokenGenesis` `TokenInfo` `TokenSpec` `TrailingStopOrder` `Trigger` `TriggerOrder` `TriggerWireSerde` `UsdcNtlScaleSerde` `UserAndUsd` `UserBalance` `UserTokenLegState` `ValidatorState` `Vote`. The 177 types without evidence keep the owner and the
basis `reviewed`: a filing, not a finding. 20 more types with this basis belong to another check. No window was moved.

### Sysroot impls

Corrected 2026-12-23 (reported by the rust-alloc review, issue #11390). `labels.py` gave `<A as B>` to the crate of the trait B whenever A was a sysroot
type, so `<alloc::vec::Vec<T> as core::ops::Drop>::drop` became `sysroot:core`. core cannot name `Vec`, so that impl is in alloc. The rule is now:

- Both crates in the sysroot: the later one, in the order core, alloc, the crates std links (gimli, addr2line, ...), std.
- `drop_in_place` glue stays core. So do the vtable shims of closures.
- A provided trait method belongs to the trait's crate. A v0 symbol says so (`Y`, against `X` for an impl), and `labels.V0` reads the symbol far enough to
  find that trait. Before, these went to the crate of the self type. Two labels cut off inside the symbol (`0x4234520`, `0x4e62420`) keep the old answer.
- A demangled name whose self type is a reference, tuple or slice keeps the trait's crate: `<&std::process::ExitStatus as core::fmt::Debug>::fmt`
  is core's blanket impl. A legacy symbol prints the impl header itself, so it has no such case here.

Effect at registry `e78dd1f76b`: 2,576 rows change (1,160,699 bytes), 2,405 of them the owner.

| Before | After | Functions | Bytes |
| --- | --- | ---: | ---: |
| core, registered symbol | alloc | 2,221 | 742,258 |
| core, registered symbol | std | 59 | 11,531 |
| alloc, std or rustc_demangle, registered symbol (provided method or shim) | core | 73 | 7,100 |
| alloc, registered symbol (provided method of a std trait) | std | 1 | 148 |
| no `registered-symbol` row, owner changes through copies, neighbours or callers | | 51 | 24,154 |
| alloc before and after, lead becomes proved by `crate-location` | alloc | 171 | 375,508 |

The last row is a side effect. With the wrong owners `alloc/src/collections/btree/node.rs` failed the 95% test of `crate-location`; now it names the registered
owner in 95% of its windows and counts as reliable. 154 + 6 of those functions had no window, and they hold only `node.rs` Locations, which an inlined
insertion would also bring. So they were checked against the registry six days later (`blind-promoted.tsv`): 105 of the 160 have been registered since, and
98 of them as alloc. Six more are labelled "alloc ... BTreeMap::insert... for a bytes::Bytes row", where the label reader picks the wrong word. The last, `0x51d4100`,
is labelled `BTreeMap<ValidatorProfile, ..>::insert` and filed under action-wire. 103 of the 105 labels name a B-tree node operation (`insert_recursing`, `bulk_push`, `remove_leaf_kv` and others); the other two only point to a window with the same body.
Three component leads change: `0x1d5aa30` and `0x34f2b10` (bridge) go to alloc by `crate-location`, `0x2b41b50` (consensus, 30 bytes) by `copy`. Their windows were not moved.

### Dependency tag on derived code

Decision for this packet: derived code with a first-party visitor inlined is first-party code and belongs to the owner of the type, without a dependency tag.
The binary shows why. Such a function holds the type's own derive string ("struct T with N elements") and the type's field or variant name table, and it calls the
type's own field decoders. The library generic around it (`rmp_serde`, `serde_json`, `serde_core` `Box<T>`) is monomorphized for that one type, so no other crate
could have produced the body. The library's own code is what stays generic: the reader, the number parsing and the error paths, which name no first-party type.
Packets that judged single cases reach the same answer (the Exchange visitor in RE-001-i11362-w01 and w05, the
`ApiSecrets` visitor in RE-001-i11362-w10), RE-001-node115-vendored-crates-owner-evidence asked for this rule and found both labellings in the registry,
and a search of the packet READMEs found none that argues the other way. `own-type` already applies this rule, and its hold-out agrees with first-party labels in 1,278 / 1,278.
`proposed-moves.tsv` lists the 1,442 registered windows (5,086,107 bytes) that still carry a tag on such code: 1,441 `vendored-crates` and 1,
`rust-alloc`. 889 of them go to action-wire. On 2026-12-25, 372 of the 1,442 had lost the tag (moves of the exchange, orderbook, l1-shared and vaults
leads, and the first batch under *Moves made after review*); 1,070 (3,939,022 bytes) still have it.

## Accuracy

Ten passes each hide a tenth of the registry and compare every rule with the hidden owner. The serde crates count as one owner. The last column only
looks at windows whose registered owner is a component; there the answer must be the exact component.

| Class | Rule | Functions | Bytes | Uncompared bytes | Hold-out: same owner | Hold-out: windows labelled first-party |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| proved | own-type | 4,519 | 12,886,780 | 3,089,012 | 1,287 / 2,385 (54%) | 1,278 / 1,278 |
| proved | registered-symbol | 95,822 | 40,324,252 | 0 | - | - |
| proved | registered-component | 6,630 | 4,722,495 | 0 | - | - |
| proved | own-location | 452 | 1,031,576 | 791,413 | 370 / 370 (100%) | 370 / 370 |
| proved | crate-location | 392 | 605,260 | 526,219 | 3,253 / 3,281 (99%) | 0 / 7 |
| proved | drop-slot | 290 | 82,255 | 54,087 | 718 / 836 (86%) | 0 / 101 |
| proved | copy | 1,101 | 247,779 | 73,842 | 18,660 / 18,992 (98%) | 1,019 / 1,330 |
| lead | type-unsettled | 692 | 1,713,442 | 456,689 | 59 / 484 (12%) | 59 / 288 |
| lead | registered-claim | 10,269 | 5,234,036 | 0 | - | - |
| lead | masked-twin | 363 | 144,381 | 61,849 | 50,393 / 50,774 (99%) | 4,152 / 4,515 |
| lead | symbol-order | 236 | 245,867 | 230,842 | 3,307 / 3,370 (98%) | 0 / 59 |
| lead | inlined-location | 792 | 2,440,339 | 2,440,339 | 700 / 823 (85%) | 700 / 819 |
| lead | inventory | 2,666 | 2,788,007 | 2,315,472 | 1,953 / 2,663 (73%) | 1,953 / 2,421 |
| lead | library-location | 3,530 | 5,145,072 | 4,802,762 | 9,842 / 14,021 (70%) | 0 / 2,352 |
| lead | vtable-sibling | 58 | 1,421 | 757 | 356 / 419 (85%) | 1 / 7 |
| lead | callers-first-party | 2,578 | 1,772,557 | 1,643,900 | 1,908 / 3,618 (53%) | 1,908 / 3,007 |
| lead | callers-dependency | 2,573 | 1,759,488 | 1,620,196 | 1,118 / 3,798 (29%) | 0 / 1,705 |

Over hidden windows, what ended as proved agreed in 25,762 of 27,349 cases (94%), and what ended as a lead in 57,800 of 64,900 (89%).

How far these numbers go:

- The scores are not blind. The order of the leads, the serde exclusion in `crate-location` and the two rejections below were chosen after looking at
  hold-out results on the same registry. Treat the scores as an upper bound for new functions.
- `copy` agrees less often on windows labelled first-party (1,019 / 1,329). The most common misses are destructors that the registry files under a component.
- `own-type` disagrees with the registry mostly by convention: the registry files the window under the serde generic. Against first-party labels it agrees in 1,278 / 1,278.
- `copy` and `masked-twin` are inflated. Many registry labels were themselves copied from one twin to the other.
- `own-type` is partly circular: 315 type owners come from registered 25-byte `expecting` functions. Only functions above 64 bytes are scored.
- The reliable file list of `crate-location` is learned outside the hidden tenth.
- Registered windows are not a random sample. They are smaller and more generic than the uncompared rest, so accuracy there may differ.
- **The inlined case, measured:** the most frequent Location named the right component in 700 / 819 (85%), against 100% for own Locations. It is a lead.
- `callers` is the weakest lead. Use it to choose where to look, not to fill an inventory.

### Blind check

`blind.py` scores the rules on functions that no window touched at `e78dd1f76b` and that `5be57a1ab6` (2026-12-23) registers. The rules never saw these windows.
They are not fully independent: a worker who registers a first-party body may have read this table to choose the component. For a dependency the matched source names the crate.

| Class | Rule | Without a window then | Registered since | Same owner | Same side (first-party or dependency) |
| --- | --- | ---: | ---: | ---: | ---: |
| proved | own-type | 464 | 343 | 220 (64%) | 225 (66%) |
| proved | own-location | 175 | 33 | 32 (97%) | 32 (97%) |
| proved | crate-location | 288 | 184 | 161 (88%) | 182 (99%) |
| proved | drop-slot | 140 | 109 | 90 (83%) | 97 (89%) |
| proved | copy | 134 | 121 | 103 (85%) | 114 (94%) |
| lead | type-unsettled | 102 | 59 | 22 (37%) | 25 (42%) |
| lead | masked-twin | 102 | 75 | 59 (79%) | 65 (87%) |
| lead | symbol-order | 200 | 130 | 109 (84%) | 126 (97%) |
| lead | inlined-location | 792 | 167 | 118 (71%) | 160 (96%) |
| lead | inventory | 2,072 | 1,311 | 915 (70%) | 1,077 (82%) |
| lead | library-location | 3,157 | 1,596 | 727 (46%) | 1,061 (66%) |
| lead | vtable-sibling | 29 | 22 | 14 (64%) | 22 (100%) |
| lead | callers-first-party | 2,261 | 1,392 | 316 (23%) | 493 (35%) |
| lead | callers-dependency | 2,190 | 1,469 | 372 (25%) | 950 (65%) |

- 12 of the 14 rules score lower than in the hold-out (all but `own-type` and `type-unsettled`). The hold-out percentages above are too high for new functions, as suspected there.
- 16 of the 23 `crate-location` misses come from the label reader, which takes `bytes::Bytes`, `instructions::` and `stable::` in a label for crates.
- `own-type` disagrees by convention again: the later windows also file derived decoders under the serde crate.
- `callers-first-party` is right in 23% and `callers-dependency` in 25%. They do not support an owner. `inventory` is right in 70%, `inlined-location` in 71%.

Two rules were tried and rejected. A static field-name table used by one type gave the exact component in 107 / 317, probably because
the linker merges equal tables. A function with only serde Locations that is called only by decoders of one owner gave it in 52 / 199.

## Components

| Component | Proved functions | Proved bytes | Compared share of proved bytes | Lead functions | Lead bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| foundation | 4,583 | 3,287,531 | 99.1% | 2,430 | 2,316,983 |
| serialization | 32 | 18,696 | 100.0% | 197 | 77,443 |
| storage | 28 | 50,765 | 67.5% | 108 | 52,937 |
| transport | 78 | 93,010 | 87.9% | 198 | 136,805 |
| consensus | 76 | 177,773 | 19.8% | 731 | 325,685 |
| node-runtime | 127 | 308,983 | 25.0% | 794 | 739,020 |
| abci | 115 | 216,955 | 59.6% | 2,406 | 1,058,418 |
| action-wire | 2,733 | 5,815,030 | 90.5% | 2,853 | 2,370,203 |
| action-dispatch | 0 | 0 | - | 736 | 804,657 |
| exchange | 441 | 1,299,426 | 55.2% | 683 | 840,858 |
| orderbook | 686 | 1,400,588 | 79.9% | 624 | 575,372 |
| risk | 360 | 738,543 | 39.3% | 759 | 627,900 |
| assets | 392 | 658,286 | 60.8% | 840 | 1,068,181 |
| fees | 207 | 473,147 | 63.2% | 221 | 136,583 |
| vaults | 173 | 307,263 | 69.6% | 98 | 75,265 |
| bridge | 147 | 333,860 | 78.2% | 268 | 188,938 |
| evm | 314 | 820,926 | 71.0% | 373 | 334,337 |
| staking | 383 | 870,068 | 81.2% | 376 | 227,131 |
| dex-registry | 201 | 441,003 | 85.6% | 802 | 1,195,794 |
| l1-shared | 258 | 723,196 | 65.5% | 409 | 276,655 |
| info-api | 314 | 209,749 | 100.0% | 320 | 279,369 |
| evm-rpc | 93 | 226,380 | 41.0% | 147 | 61,892 |
| constants | 6 | 608 | 100.0% | 39 | 35,529 |
| **all components** | 11,747 | 18,471,786 | 79.2% | 16,412 | 13,805,955 |
| **vendored crates** | 52,656 | 19,669,154 | 99.1% | 5,745 | 6,156,176 |
| **Rust sysroot** | 32,465 | 14,687,240 | 96.5% | 1,600 | 1,282,479 |
| **native libraries** | 12,338 | 7,072,217 | 100.0% | 0 | 0 |

`per-owner.tsv` has every crate. action-dispatch has nothing proved, and no rule here can prove it. Its patterns in
`research/components.json` are `l1/exchange/impl_execute_action.rs` and an agent-made `handlers/` folder, and neither path occurs in the binary. The exchange
source files that do occur (`impl_user.rs`, `impl_trading.rs` and others) belong to the exchange component.

### Unknown functions

| Reason | Functions | Bytes |
| --- | ---: | ---: |
| no evidence of its own; its callers have different owners | 1,220 | 756,752 |
| only Locations of several libraries | 109 | 329,022 |
| no evidence of its own and no direct caller found | 460 | 198,604 |
| no evidence of its own; its callers have no owner | 160 | 86,848 |
| no evidence of its own; only reached through a table | 351 | 45,256 |
| listed by several inventories | 36 | 44,662 |
| equally many first-party Locations of several components | 12 | 42,850 |
| names type T, whose component is not settled | 2 | 12,416 |

## Double claims

639 functions are listed by two or more inventories (the issue counted 595 earlier). 161 are settled for one claimant, 3 are proved to belong to
none of them, 241 have only a lead towards one claimant, and 234 stay open. `double-claims.tsv` gives the evidence for each.

## Windows under a questionable owner

The tables move nothing; `proposed-moves.tsv` lists each window with its evidence. The two reviews under *Moves made after review* moved every
`other component` window that held up; the 3 left are the kept `GossipPriorityGasAuctionChange` decoders.

| Kind | Windows |
| --- | ---: |
| dependency tag on derived code of a first-party type | 1,442 |
| drop glue counted as a component | 102 |
| label and component disagree | 274 |
| other component, type table | 3 |
| unsettled type | 328 |

- `dependency tag on derived code of a first-party type` is one policy question, answered above under *Dependency tag on derived code*.
- `label and component disagree` trusts only the label text. `label_review.py` checks each window against its own code (`label-review.tsv`): 268 of the 274
  name no type in their code, so only the label speaks for a move, and none was moved. 6 use the field-name table of the label's type, all
  `GossipPriorityGasAuctionChange`, whose owner rests on reviews only; they were kept as well. None of the 274 is in the RE-002 `debug-names.tsv` or
  `contradictions.tsv` lists, which another worker is fixing.
- `unsettled type` are windows whose type has a `split`, `pattern`, `layer` or `payload-part` basis.

### Functions named in the issue

- **0x2aeaef0** (22,372 bytes): node-runtime, lead. It holds 17 Locations of `node/src/node.rs` and `node/src/hl_node.rs` against 6 of
  `info_server/src/abci_state_info_handler.rs`, and its only caller holds `hl_node.rs` Locations. action-wire, node-runtime and info-api all list it.
- **0x2bac580, 0x5479010, 0x44643f0**: the same masked body three times, the variant reader of `MainOrHip3`. Each has one direct caller and that caller names the type. All three
  belong to dex-registry. 0x44643f0 is the odd one: it is registered with a dependency tag.
- **The eight abci windows** (0x28a6990, 0x28a7a80, 0x28a81d0, 0x28a8ea0, 0x5370490, 0x5370950, 0x5371b90, 0x53735b0): neither abci nor bridge, but l1-shared. They
  write the fields `name`, `hsc`, `i`. The three field readers for those names (0x18b42c0, 0x3038d70, 0x48810e0) have 30 direct callers, and
  all 30 name `RawSignatureTracker`, whose source file is `l1/src/raw_signature_tracker.rs`. The functions are generic: bridge state calls these eight.
  [RE-001-node115-raw-signature-tracker-owner](../RE-001-node115-raw-signature-tracker-owner/README.md) tied 42 of the 60 writers to a tracker field by
  struct offset and moved the 25 abci and bridge windows. Commit `763273e6d3` moved the last six, which RE-008 had registered under consensus.
  All 60 are now registered as l1-shared.

`largest.tsv` covers the 20 largest uncompared functions. Five of the largest six hold only serde Locations and are called only by a function that names `Exchange`. They read
parts of the exchange state, but by the rejected rule above that is not enough to give them to exchange.

`gaps.tsv` lists the `.text` ranges that no frame record covers. No owner is given for them.

## Moves made after review

The 89 windows whose own source file or type path names another component (`other component, source file` and `other component, type table` above) were
reviewed one by one. `move-review.tsv` gives the verdict and the reason for each.

- 83 hold. 74 changed owner here (commit `bbb4b1cf3f`), all with their component field and label. Two of the 74, the timed and recording
  cvalidator handlers `0x560fa10` and `0x560ff80`, had been moved from action-dispatch to exchange an hour earlier by `4164c8a4c8`,
  so for them the row only records the old owner. Ids, extents, sources and evidence are unchanged. The other 9 (NoVoter and Round, consensus to l1-shared) had already been moved by RE-008-node115-consensus-owner-corrections. Two of the 74 are alloy `LogData` functions: they are filed
  under foundation with the `vendored-crates` tag, like the two other LogData windows.
- 6 do not hold, and the type table was wrong for them. `Mempool` is the l1 EVM mempool held by `BuildBlockContext`, not `node/src/consensus/mempool.rs`, so its
  three decoders stay with evm. `ErrDurGuard` is decoded from Exchange and Oracle in l1, which the node crate cannot be part of; its three decoders stay with foundation.
  `type_table.py` now has a `layer` basis for this case. A type whose `expecting` windows say consensus, node-runtime, info-api or evm-rpc, but whose
  decoders are reached only from decoders of l1 types, takes the component of that l1 holder, or none if the holders differ. It is a lead, never proof.
  11 types get it: Mempool and BuildBlockContext go to evm; ErrDurGuard has no single holder; MakeQuorumState, PriorityDequeEntry, PriorityKey,
  PriorityTracker, GossipPriorityParams, PriorityRateDelayParams, ValidatorHardPolicy and ValidatorL1StreamTracker go to the l1 component that holds them.
- 4 moves rest only on Locations of one file, which an inlined callee could also bring: `0x38c2580` (evm/hash.rs), `0x3915d30` (evm_db.rs), `0x3c43150`
  (perp_meta.rs) and `0x446bf60` (oracle.rs). For three of them the windows next to them in address order are registered to the new owner, which supports the
  move without proving it. `0x3915d30` has mixed neighbours.

- evm-lead review (issue #3918, 2026-12-17) moved 14 more windows, appended to `moved-windows.tsv`. Five JSON readers of evm wire types
  (`SealedHeaderWire`, `Mempool`, `TransactionSignedWire`, `SealedBlockWire`, `BuildBlockContext`) go from foundation to evm, per the
  Mempool and BuildBlockContext ruling above and the same move made earlier for the `EvmTxLookup` and `ReceiptWire` readers. Seven exact copies
  with differing callees that the bulk copy job had filed under abci are helpers whose only caller is the `HyperEvm` writer `0x434af20`
  (keys `l1_to_evm_native_token_queue`, `l1_to_evm_erc20_queue`, `disabled_core_writer_actions`, `mempool`, ...) or the `Mempool`
  writer `address_to_txs` under it; they go to evm. Two more copies whose only caller is the alloy `Header` writer `0x432adb0`
  (camelCase keys such as `logsBloom`) go to foundation with the `vendored-crates` tag. Ids, extents, sources and evidence are unchanged;
  the labels gain the field or caller in front of the old text.

The tables rebuilt after those moves, with the `payload` basis, proposed 195 more `other component` moves. `move-review-2.tsv` gives each verdict.
Commit `e78dd1f76b` moved 189 windows; their ids, extents, sources and evidence are unchanged, and labels that began with the old component name now
begin with the new one.

- 123 `expecting` windows of 41 `payload` types go to action-wire, from staking 30, vaults 24, evm 15, bridge 12, risk 12 and others.
- 40 decoders whose own derive string names a type with a source file elsewhere: 30 `RawSignatureTracker` decoders from foundation to l1-shared,
  `Hyperliquidity` to l1-shared, `PerpDex` to dex-registry, `Level` to orderbook and `GossipConfigInner` to node-runtime.
- 26 decoders whose type has `expecting` windows under one other component only (`ValidatorState`, `CValidatorProfile`, `Proposal`, `Trigger`, `OpenOrderTracker`,
  `HardforkHashTracker`, `ExtraAgent`, `UserAndNonce`, `EvmEscrowLimits`, `OutcomeSpec`).
- 6 kept: three `DelayedActionId` decoders (not an `Action` variant, see above) and three `GossipPriorityGasAuctionChange` decoders, whose owner rests on
  reviews only and which sits inside a gossip-priority action.

- l1-shared-lead review (issue 3914, 2026-12-18) applied the dependency-tag rule to 16 rows of proposed-moves.tsv (64,020 B):
  the decoders of ExtraAgent (5), Context (2), MultiSigSigners (3), MultiSigTracker (3) and RawSignatureTracker (3) go from foundation with the
  vendored-crates tag to l1-shared without a tag. Six bodies load their own derive strings ("struct MultiSigSigners with 2 elements",
  "struct Context with 13 elements", "struct ExtraAgent with 3 elements"); the other ten hold the type through their field decoders (owners.tsv.gz
  rule own-type). l1-shared already holds the expecting, visit_str, visit_seq and any_inner decoders of the same five types, so each type now sits
  in one component. Kept as leads: MultiSigVecData (split), ValidatorHardPolicy (layer; consensus holds its expecting functions), and the
  BoleUserState::leg_shares 0x3692f30 (risk), whose only evidence is its label. String loads and owner rows are in
  l1-shared-lead-moves.log; the moves are rows of moved-windows.tsv.
- l1-shared-lead, 2026-12-23: the hash signature tracker add twins 0x5afa7f0 and 0x5afadd0 (2,982 B) go from l1-shared to abci.
  Every first-party panic Location they address names l1/src/abci/hash_signature_tracker.rs (lines 107, 123, 174, 184), the
  owner table already gives them abci (own-location), and the six other functions it ties to that file are abci windows.
  l1_shared_moves.py (check_locations) re-reads the Locations; output in l1-shared-lead-moves.log.
  Two more the same day: the AgentTracker serializers 0x2897360 and 0x4d6f9c0 go from exchange to l1-shared. Each loads the AgentTracker
  field names user_to_main_agent, user_to_extra_agents and agent_to_user (agent_tracker.rs, l1-shared scope); see l1-shared-lead-moves.log.
  And the spot tick-size helper 0x3be2a50 goes from l1-shared to assets: its own panic Locations are l1/src/spot_meta.rs:590, :119
  and :1055, and research/components.json gives l1/spot_meta.rs to assets. The owner table had it as a registered-claim lead.
  Eight retain predicates of RE-001-i3917-bridge-retain-predicates (drop_listed_rows) go from l1-shared to orderbook: each is
  called only from orderbook Book user map filter bodies (that packet, callers.log).
  l1-shared-lead review (issue 3914, 2026-12-22) moved six Debug formatters of RE-007-node115-stream-e2-debug-byte-matches out of l1-shared.
  Each body passes its type-name literal (lea rsi, length in edx) to the core Formatter debug helpers, and type-owners.tsv settles the type
  (reviewed): PriorityRate `0x241ea90`, `0x2453910`, `0x50d8a20`, `0x51f5840` to node-runtime; OrderBuilderInfo `0x5940be0` to orderbook;
  SubBuilder `0x5941770` to fees. `0x51f5840` was labelled priority_rate_limit_fmt but loads PriorityRate (12 bytes); the label is corrected.
  The leading "l1-shared" is dropped from all six labels. Kept in l1-shared: the Decibps and Nonce formatters (type owner l1-shared).
  Not decided: Float `0x44db400` and Unverified `0x5b08b00` (no type-owners row). [l1_shared_moves.py](l1_shared_moves.py) checks each row;
  its output is in l1-shared-lead-moves.log. RE-001-i3914-l1-shared-relocations now replays with moved.restore, so its derivation is unchanged.
  Three more of that packet (drop_listed_ids: L1Map retain 0x3ce8df0, retain_mut 0x454f190, ExtractIf::next 0x3877d60) go
  from l1-shared to assets on 2026-12-19: 0x3ce8df0 is called only from 0x2c509b0, 0x55bef10 and 0x55c0010, whose own
  Locations are spot_meta.rs and asset/pdi.rs; the other two are called only from 0x3ce8df0.

- l1-shared-lead review (issue 3914, 2026-12-22) applied the same rule to five decoders registered that day under foundation with the
  vendored-crates tag: rmp-serde 0x17f5f80, 0x2f7b110, 0x47cbfd0 (7,385 B each) and serde_json 0x3fe4f20 (4,210 B), 0x40f88e0 (4,195 B),
  30,560 B in all. Each loads the derive string "struct RawSignatureTracker with 3 elements" through a relocated &str (3 or 5 sites);
  type-owners.tsv gives RawSignatureTracker to l1-shared (l1/src/raw_signature_tracker.rs). They go to l1-shared without a tag. The serde_json
  labels name the harness record (VoteTrackerInner<...>) that reproduced the layout; the short field-name loads ("h", "s", "c" slices of a
  string pool) are not a VoteTracker type name. l1_shared_moves.py (check_derived) re-reads the string loads; output in l1-shared-lead-moves.log.
- l1-shared-lead (issue 3914, 2026-12-23), agreed with consensus-lead and action-wire-lead: the five BlsRSBytes {R_bytes, s_bytes}
  serializers that RE-008-node115-consensus-owner-corrections had given to l1-shared as a default (0x23bd7e0 0x3663f60 0x534c140,
  573 B; 0x23bda20 0x534c020, 284 B) move to action-wire. Owner from callers only: the three larger bodies are called only from
  Serialize for RegisterValidatorAction windows (action-wire; type-owners basis payload), the two smaller only from vendored
  serialize_entry. The type's file is unknown; if it turns out to be consensus BLS code, they move again. l1_shared_moves.py
  (check_callers) re-reads the direct calls; rows in moved-windows.tsv; no dependency tag.
- l1-shared-lead (issue 3914, 2026-12-23, evening): the two serde_json struct-map serializers 0x2d22660 and 0x58de770 (475 B
  each, wave-3 serialize census, labelled SpotHyperliquidityRange, a name absent from #115) move l1-shared -> exchange. Each
  passes exactly the four field keys spot, order_ntl, max_px, ema, in that order, to the serialize_field helpers: the fields
  of ReserveAccumulator, which type-owners.tsv gives to exchange (reviewed). Their only callers are generic serde_json
  collect_seq instances (foundation, vendored-crates), so the type is the evidence. Labels now name ReserveAccumulator (old
  label in moved-windows.tsv); ids, extents and evidence are unchanged. l1_shared_moves.py (check_fields) re-reads the key
  loads; output in l1-shared-lead-moves.log.
- abci-lead review (issue 3923, 2026-12-23) moved 20 field writers (3,593 B) out of abci. Each is a serialize_field or
  L1Map::serialize body with its key literal inlined, and its only reference in #115 is one call from a struct serializer of
  another component: 13 from the assets 21-field limits record writers 0x275b820 and 0x4d7bfa0 (to assets), 5 from the Bridge2
  state serializers 0x291e600 and 0x5afb950 (to bridge), 2 from the FeeTracker serializer 0x28b7cf0 (to fees). Owner from callers
  only; ids, extents, sources and evidence are unchanged, and labels that began with 'abci ' now name the new owner (old label in
  moved-windows.tsv). abci_moves.py re-scans calls, jumps, rip-relative loads and RELATIVE addends for every start; output in
  abci-lead-moves.log. Not moved: 0x293c640 (copy-registration shard; its caller 0x2927020 is an assets copy) and 0x4daa060
  (called only from fees 0x56795d0, but RE-009-abci-map-value-writers pins it as abci).
- Run 14 of the same review moved three more windows (1,719 B) to action-wire: the HeightTxIndex struct serializers 0x2756230,
  0x3bef260 and 0x4d76070. Each is called once, from the action-wire DelayedAction JSON writer (0x2755630, 0x3beee80, 0x4d75560)
  whose id field has that type. Not moved: the Hyperliquidity ensure_orders gate copies 0x5185200 and 0x5185480 (only caller is
  the fees daily_fee_sweep pair, but the code is an Exchange-level Hyperliquidity step with a hyperliquidity_ensure_orders
  profiling guard; l1-shared owns l1/src/hyperliquidity.rs; owner not proved).
- Run 14b moved 0x4daa060 (233 B), the code_to_referrer L1Map value writer, to fees: its only caller is the fees FeeTracker
  writer 0x56795d0 (the field belongs to FeeTracker, which type-owners.tsv assigns to fees). test_abci_map_value_writers_115
  now expects fees for it; the label was rewritten by hand (old label in moved-windows.tsv).
- Run 14c moved 25 windows (12,634 B) out of abci. By type (the body is the type's own rmp_serde SerializeStruct, and
  type-owners.tsv assigns the type by its source file): SpotClearinghouse 0x22e6790 and 0x5aefeb0 to risk
  (l1/src/spot_clearinghouse/spot_clearinghouse.rs); SpotMeta 0x2926290 and 0x5a28380 to assets (l1/src/spot_meta.rs). By sole
  caller: 21 SpotClearinghouse field writers (user_states sequences, token_to_genesis / token_to_max_supply L1Maps, native_token,
  eebl, eec, pmr, soh, spot_dusting_opted_out_users, evm_transfer_escrows, token_fees_collected,
  token_to_pending_evm_contract) to risk. Not moved: 0x417a2c0 (user_states copy called from unregistered 0x3c13960); the dcopy
  windows 0x5b68120 and 0x5b683d0 (copy-registration shard, left to the copier). Left to the assets and risk leads: assets
  windows labelled SpotClearinghouse::<field> 0x3d34a30, 0x3d34b50, 0x3d37710 and 0x5b69840 (0x5b69840 is called from
  0x5aefeb0, so it is a SpotClearinghouse field); 0x5aada00 and 0x5aaf650 are called from the SpotMeta serializer 0x5a28380,
  so assets fits them but their SpotClearinghouse labels do not.
- Run 15 moved 10 windows (6,077 B) out of abci by type (TYPE_BODIES in abci_moves.py). Each is the derived
  <T as Serialize>::serialize of a type whose type-owners.tsv row has basis 'reviewed', and each is called exactly once (from a
  generic rmp-serde helper tagged foundation/vendored-crates, or from an Exchange field writer), so the caller does not decide the
  owner: ValidatorL1VoteTracker 0x275d1c0, 0x3691250, 0x518c690 (561 B each) and StakingLink 0x46a0530, 0x53645b0 (972 B),
  0x46a0900, 0x5364340 (614 B) to staking; OracleKindMap 0x29a08e0, 0x517ec20 (353 B) to risk; SpotInfo MessagePack 0x5a27d20
  (516 B) to assets. The generators RE-002-i11389-p18-staking-link/census.py and RE-001-node115-spot-info-dual/check.py still
  write component abci for these if rerun with registration; their owners must be taken from moved-windows.tsv. Not moved
  (field writers serialize_field::<T> follow their Exchange caller, which 3923 keeps in abci): CStaking, Delegations,
  MultiSigTracker, ActionDelayer, ValidatorL1StreamTracker, Chain, PriorityTracker, BolePool, LocusMisc field writers;
  the copy-registration windows (exact copies of fees, staking, l1-shared drops) are left to the copier.
- node-runtime-lead review (issue 3927, 2026-12-18) applied the drop-glue convention to node-runtime: 123 windows (49,294 B) that
  this table proves to be drop glue (31 `drop-slot`, 92 `copy` of a drop slot or a `rust-core` drop window) keep component
  node-runtime and gain `dependency: rust-core`. Rows of `moved-windows.tsv`; see
  RE-012-node115-node-runtime-function-inventory/README.md. Ids, extents, labels, sources and evidence are unchanged.
- node-runtime-lead review (issue 3927, 2026-12-18) moved 10 windows (3,480 B) from node-runtime to foundation. This table proves
  them to be copies (rule `copy`) of the foundation L1Map drops `0x2308d40` and `0x29339e0`. Seven are called only from l1
  code (callers load `l1/src/spot_meta.rs`, `perp_meta.rs`, `qtys/impl_wei.rs` or `dex_registry/clearinghouses.rs`); three
  exact copies have no caller with a Location or a node-runtime owner. Callers and their Locations are in
  RE-012-node115-node-runtime-function-inventory/copy-callers.log. Thirteen other foundation copies (44 B drop pads) stay
  under node-runtime; see that packet's README. Ids, extents, labels, sources and evidence are unchanged.

- transport-lead review (issue #3911, 2026-12-17) moved 6 windows.
  The three `ClientBlocksError` impls `0x2e464f0` (bincode decode; it loads the enum name), `0x5a2d540` (Debug; variant names `PeerOnlyRequest`,
  `InvalidRange`, `RangeTooLarge`, ...) and `0x5aaa0c0` (Display; "rate limited", "no client blocks to serve") go from transport to node-runtime:
  the binary spells the type `node::nv_stream::ClientBlocksError` (in the `Result<Vec<Unverified<ClientBlock>>, ...>` type name), and
  `net_utils` has no gossip source file. Their labels drop the `transport transport gossip` prefix; the RE-012 wave3 count test uses `restore()`.
  A fourth move: `0x5a2e730`, the Debug of `&GossipRpcResponse` (variant names `ClientBlocks`, `Peers`, `GossipStatus`), goes from transport to node-runtime.
  The response decoders `0x2e466b0` and `0x5aac7c0` load its field type names `node::gossip_rpc::GossipStatus` and
  `Result<Vec<Unverified<node::consensus::client_block::ClientBlock>>, node::nv_stream::ClientBlocksError>`; `net_utils` is below `node` and cannot hold
  those types, so the enum is node code (node/src/gossip_rpc.rs). `GossipRpcRequest` (`0x5aac6a0`) holds no node type and stays a lead.
  The string loads behind both moves are logged in transport-lead-moves.log (refs output for 0x2e466b0, 0x5aac7c0 and 0x5a2e730).
  Moves five and six (2026-12-18): the result destructors 0x26a9c30 and 0x57d7990 go from transport to node-runtime. The limited decode 0x26ff210
  calls the response decoder 0x2e466b0 and then 0x26a9c30 on its result; 0x58606f0 calls 0x4e465a0 (which calls the decoder 0x5aac7c0) and then 0x57d7990.
  They drop Result<GossipRpcResponse, DecodeError>, a node type; the call edges are in transport-lead-moves.log. The limited decode itself is net_utils code and stays.
  The other transport rows of `proposed-moves.tsv` stay: `0x4770c90` (tokio Location only) is the net_utils lock-profile counter rebuilt in
  RE-012-node115-lock-profiles and reached through slot `0x64eb1a8`; the gossip-priority rows wait for the type decisions.

- exchange-lead review (issue 3919, 2026-12-19) applied the dependency-tag rule to all 79 exchange rows of proposed-moves.tsv (252,871 B):
  decoders of RawRateCurve, Template, TemplateRole, UnvalidatedTemplateRole, TemplateTracker, OutcomeSpec, SettledOutcomeSpec, OutcomeSideSpec,
  UnvalidatedTemplateInstance, UnvalidatedNamedOutcomeTemplateInstance, UnvalidatedOutcomeNameAndDescription, UnvalidatedAnnotation,
  ReserveLegState and GossipPriorityParams go from foundation (70) and action-wire (9), each with the vendored-crates tag, to exchange without a tag.
  [exchange_moves.py](exchange_moves.py) checks every one: each body has a RIP-relative load that reaches its own type's derive string
  ("struct RawRateCurve with 4 elements", "struct variant TemplateRole::QuestionOutcome", ...), in all 79 cases through a .data.rel.ro slot
  filled by an R_X86_64_RELATIVE relocation, which the census string scan does not read. The output is exchange-lead-moves.log; the moves are
  rows of moved-windows.tsv. Ids, extents, labels, sources and evidence are unchanged. That the types are exchange's comes from owners.tsv.gz
  (rule own-type); this review did not test the type owners again.

- orderbook-lead review (issue 3915, 2026-12-19) applied the dependency-tag rule to 71 of the 82 orderbook rows of proposed-moves.tsv
  with this kind (222,323 B): decoders of Trigger, Half, OrderBuilderInfo, LevelSummary, Level, TwapTriggerWire, TwapDetailsWire,
  TriggerWireSerde, CancelByCloid, Cancel, TwapTracker and OpenOrderTracker go from foundation (70) and action-wire (1), each with the
  vendored-crates tag, to orderbook without a tag. [orderbook_moves.py](orderbook_moves.py) is exchange_moves.py with two changes: a row
  moves only when its own owners.tsv.gz row is `component:orderbook` by rule `own-type`, and a row that fails a check is printed as a
  kept lead instead of stopping the run. Every moved body has a RIP-relative load that reaches its own type's derive string, through a
  .data.rel.ro slot filled by an R_X86_64_RELATIVE relocation. Kept as leads (11): PriorityKey x3 and CloidTracker x3 (owners.tsv
  `type-unsettled`), UserCloidTracker x2 and CloidTracker x2 (owners.tsv `crate:serde_json` by registered symbol), and the 25-byte
  `Entry` body 0x24202c0, which loads no derive string. Output: orderbook-lead-moves.log; the moves are rows of moved-windows.tsv.
  Ids, extents, labels, sources and evidence are unchanged; type ownership comes from owners.tsv.gz and was not retested here.

- action-wire-lead review (issue 3912, 2026-12-17) moved 6 windows from foundation (`vendored-crates` tag) to action-wire, appended to
  `moved-windows.tsv`: the `VoteGlobalAction` decoders `0x2871710`, `0x4686df0`, `0x534f7a0` and the `ValidatorL1VoteAction` decoders
  `0x2888ae0`, `0x4694200`, `0x50b9730` (RE-008-alt-global-votes). The census tags derive visitors as serde code unless their `.rodata`
  holds the type's own names; it does not read `.data.rel.ro`. Each of the six loads the 13-name `VARIANTS` slice of
  `OutcomeDeployOperation`, which both vote enums nest (`VoteGlobalAction::LL`, `ValidatorL1VoteAction::O`), so the body is the
  derive code of an action-wire type, not serde library code. Observation: `name slice` lines of
  [RE-010 action-wire owned inventory](../RE-010-node115-action-wire-owned-inventory/offline.log). No other `vendored-crates` window of that census
  loads one of those two slices; slices of the other vote types were not checked, so the other 219 keep the tag for now. Ids, extents,
  labels, sources and evidence are unchanged.

- risk owner moves of commit ac898dd8d6 (issue #3916, 2026-12-19) are recorded here after the fact: the five `BoleRateCurve` serializers
  `0x23cc620`, `0x23ccbc0`, `0x44942a0`, `0x537e6a0`, `0x537e7f0` went from risk to exchange and `BoleUserState::leg_shares` `0x3692f30` from
  risk to l1-shared. That commit changed only the registry component and label prefix and did not append them to `moved-windows.tsv`, so
  the risk and exchange relocation replays, which select their inputs by component, lost or gained these windows. The six rows restore the
  owners those replays were built with. Ids, extents, sources and evidence are unchanged.
- risk-lead review (issue #3916, 2026-12-19) moved 6 more windows from risk to exchange: the RateCurve any_inner decoders
  `0x1910830`, `0x3098940`, `0x4b3ae10` (RE-008-alt-exchange-book-records; the census symbol names
  `alt_state_decode::exch::RateCurve`) and the AbstractionReturns newtype shims `0x274e320`, `0x446b580`, `0x5aeb640`
  (RE-001-node115-p11-newtype-rmp-shims; each loads its name literal). type-owners.tsv gives both types to exchange (reviewed); this
  review did not test the type owners again. [risk_moves.py](risk_moves.py) checks each row; its output is risk-lead-moves.log.
  Ids, extents, labels, sources and evidence are unchanged; the moves are rows of moved-windows.tsv.
  The same review appended 22 earlier risk moves that had changed only the registry: 9 RateCurve windows of commit 14e380ca00
  (to exchange) and 13 borrowLend visitors of commit 3d7e41b8b5 (10 BoleOperation to exchange, 3 BoleAction field visitors to
  action-wire). Without these rows the RE-007-i3916-risk-relocations replay lost the BoleOperation bodies.
  Six more the same day go from risk to exchange because the #115 body loads its own type name: the TemplateRole variant
  visitors `0x25d3a80`, `0x44647c0`, `0x54797f0` (a relocated slot to "StandaloneOutcome", "Question", "QuestionOutcome"; their labels drop
  the `risk risk` prefix) and the newtype deserializers of Outcome `0x3c04a00`, SettledOutcome `0x3c05340` and Question `0x3c0bf40`
  (a lea of the name). check_loads() in risk_moves.py prints each load. The other risk windows labelled Question, QuestionSpec,
  OutcomeSpec, OutcomeTracker or SettledOutcomeHistory load only shared short-key pools or jump tables, so they stay with risk as leads.
  A caller review the same day (issue #3916) settled 33 of those leads and moved them from risk to exchange: the serializers and
  visitors of Question, QuestionSpec, OutcomeSpec, OutcomeEntry, OutcomeTracker, TaggedName, SettledOutcomeSpec and
  SettledOutcomeHistory in RE-007-i3916-risk-relocations-wave1, RE-007-node115-risk-outcome-rmp, RE-007-risk-settled-rmp,
  RE-007-node115-risk-question-entry and RE-007-i3916-risk-serde-visitors-wave1 (27,657 B). check_callers() in risk_moves.py finds every
  e8/e9 rel32 call or jump into each body and every RELATIVE relocation slot that holds its address. It follows each caller chain through
  dependency windows, copy windows and the moved set until it reaches a first-party window. 26 chains end only in exchange, assets or
  abci state writers, and none ends in risk. No relocation slot holds any of the addresses. The other 7 chains end without a
  registered owner: 0x3bde300 and the OutcomeEntry/OutcomeSpec copies 0x4d797f0, 0x4d79da0, 0x4d7aa20 and 0x4d7adf0 are reached only from
  unregistered code, and 0x3c0bfe0 and 0x3c0c360 only through dependency windows that have no direct caller. Those 7 rest on type-owners.tsv
  (exchange, reviewed) or on their copy group alone. OutcomeEntry and TaggedName are not in type-owners.tsv. They move as fields of
  OutcomeSpec and Question. 0x4491020 and 0x4648350 name no type and move on their callers alone (exchange). Labels drop the `risk` prefix; old labels are
  in moved-windows.tsv. Kept with risk: the question lookups 0x3c08e50, 0x3c093d0, 0x3c0a5b0, 0x3c0c7c0, the question clone 0x3d37ae0,
  the OutcomeDeployer expecting functions (OutcomeDeployer is risk in type-owners.tsv), the OutcomeKind visitors and the market-id admissions.
  The 21 xcopy/dcopy windows of these bodies keep the owners that the copy registration assigns.
- abci dependency tags of commit 25590b159b (issue #3923, 2026-12-19) are recorded the same way: eight abci windows that copy rust-core or
  rust-std code (`0x24a7460`, `0x5615af0`, `0x5b16ef0`, `0x2930210`, `0x2930b30`, `0x3d95590`, `0x41c70d0`, `0x41d4490`) keep component abci
  but gained a dependency tag, which removed them from the abci relocation replays.
- action-wire-lead review (issue 3912, 2026-12-19) moved 172 windows (78,790 B) to action-wire, appended to `moved-windows.tsv`:
  the field visitors of 19 `payload` types (staking 82, bridge 20, fees 20, vaults 20, exchange 10, orderbook 10, risk 10).
  Each loads the `FIELDS` slice of its type and is called only by that type's decoder, which this packet already assigns to
  action-wire by `own-type`. Labels now name the calling decoder's type (old labels are in `moved-windows.tsv`). Ids, extents,
  sources and evidence are unchanged. Evidence: `payload_moves.py` and `payload-moves.tsv` in
  [RE-010 action-wire owned inventory](../RE-010-node115-action-wire-owned-inventory/README.md).
- risk dependency tags (issue 3916, 2026-12-19): the three rayon windows of the per-asset mark collection, the bridge helper
  `0x29f9d30`, the join_context closure `0x2951bf0` and the Folder::consume_iter fold `0x24e5d00` (RE-007-node115-risk-mark-collect,
  all three extent mismatches with no byte credit), keep component risk and gain dependency vendored-crates. Their labels name
  rayon functions, and every other rayon window that risk owns (fold_with 0x3914420 and 0x3914de0, bridge helpers 0x3ebf2d0,
  0x3ebe180, 0x3ec0260 and 0x3ec0cf0, par_extend 0x3d9bdf0) already carries that tag.
- storage-lead review (issue #3910, 2026-12-22) moved 4 savep<T> instances out of storage. savep is a generic
  (error templates 'savep ' at 0x44e417); other lanes register each instance under the component that instantiates it
  (abci write_value<T> 0x422ed40, transport alert savep 0x4773b90). 0x422f030 (LtHashes, lt_hashes.json) has one direct
  caller, evm 0x38c2580, and moves to evm. Its differing-callee copies 0x26a4e10, 0x50dd6e0 and 0x50df110 each have one
  direct caller, a base FileModTimeTracker<T>::load_or_default instance (foundation), and move to foundation. Labels are
  unchanged. 0x422f320 (restore height) stays storage: its caller 0x44681e0 is storage. Only direct call/jmp rel32 sites
  were searched; address-taken uses were not. [storage_moves.py](storage_moves.py) checks each row; its output is
  storage-lead-moves.log.
- node-runtime-lead review (issue #3927, 2026-12-24) moved 2 windows from transport to node-runtime: the two
  gossip_rpc_request polls 0x2ae0100 and 0x2cb1eb0 of RE-012-i3911-gossip-request-polls. Their own Locations are
  node/src/gossip_rpc_client.rs:73:96 (node-runtime) and the inlined base/src/lu.rs wrappers (foundation); they hold no
  net_utils Location, and net_utils is below node (the transport-lead moves of 2026-12-18 use the same rule). Every direct
  caller holds node-runtime Locations. The exchange poll they call, 0x2b69d20 (net_utils Locations), stays transport.
  Labels are unchanged. [node_runtime_moves.py](node_runtime_moves.py) checks each row; its output is node-runtime-lead-moves.log.
- info-api-lead review (issue #3921, 2026-12-22) moved 2 windows out of info-api. 0x2a38440 (the eth_usingBigBlocks
  flag read closure under the profiled lock) has two direct call sites, both in evm-rpc 0x2a24be0 (evm_rpc.rs:454
  handler), and moves to evm-rpc. 0x3dd4ec0 (a differing-callee copy of the info builder-keys body) has one direct
  caller, the l1-shared vote helper 0x451db50, and moves to l1-shared. (2026-12-23: the hourly copy registration placed 0x3dd4ec0 back under info-api by inheritance, since l1-shared is a SHARED caller there; the row is dropped from moved-windows.tsv and the owner is an open doubt.) Labels are unchanged. Only direct call/jmp rel32
  sites were searched. [info_api_moves.py](info_api_moves.py) checks each row; its output is info-api-lead-moves.log.
- info-api-lead review (issue #3921, 2026-12-23) moved 3 profiled-lock closures out of info-api. They were registered under
  info-api by RE-012-node115-profiled-reads-01 and -locks-02 because an older info-api inventory listed them. Each is called
  only from a generic foundation lock wrapper, and every caller of that wrapper is an unregistered function with a proved
  own-Location owner: 0x2a5ac50 and 0x4fc7980 (via 0x29be600 / 0x4f1a940 from 0x2af7150 / 0x4dfe6d0,
  node/src/consensus/execution_state.rs:128) move to consensus; 0x4fc1160 (via 0x4f2baf0 from 0x4ec71b0, node/src/artifact.rs:26)
  moves to node-runtime. Ids, extents, labels and sources are unchanged. HOP_MOVES in info_api_moves.py checks the two hops.
- risk-lead review (issue 3916, 2026-12-22): the outcome name template expander `0x4491460` (885 B) and the name length check
  `0x4491be0` (363 B) of RE-007-i3916-outcome-name-templates move from risk to exchange (component only; ids, extents, sources and
  relocation evidence unchanged). Neither has a Location or type string of its own. `check_slot_chains()` in `risk_moves.py` walks
  every caller, direct e8/e9 calls and code that loads a RELATIVE slot holding the function address (each confirmed with capstone),
  until it reaches an FDE whose owner rule is own-location: all 21 and 4 caller edges end in the three outcome-deploy handlers
  `0x2c59960`, `0x55cfe90` and `0x55d1ff0` (`l1/src/exchange/impl_outcome_deploy.rs:221`, component exchange). Output in
  `risk-lead-moves.log`.
- bridge-lead review (issue 3917, 2026-12-23): `0x29209a0` (687 B, RE-010-alt-action-deserializers, label "Deserialize for
  SetUsdcRouting") moves from action-wire to bridge and is relabelled. Its direct callers are the Bridge2 JSON reader `0x1e75780` and
  the serde `SeqAccess::next_element` `0x1d6f690`, whose only direct caller is that reader. It loads the field list `[i, a]` at
  `0x643e000`. The harness name came from an action type of the same layout (`SetUsdcRouting` is `b | c { i, a }`); the
  action-wire reader with that body is `0x28e6930`, called from `0x2943460`. The RE-010 Bridge2 model names the field type
  `BridgeReserve` (`U | D { i, a }`); the binary does not name it. The band-2 copy `0x44d4250` was already bridge.
  [bridge_moves.py](bridge_moves.py) checks the callers (direct call/jmp rel32 only); output in `bridge-lead-moves.log`.
- bridge-lead review (issue 3917, 2026-12-23): the three `expecting` bodies of `VoteEthDepositAction` (`0x292dd50`,
  `0x4692c80`, `0x5942670`, 25 B each, label unchanged) move from bridge to action-wire. Each loads the text
  `struct VoteEthDepositAction`, and `type-owners.tsv` gives that type to action-wire (payload part), as for every other
  `VoteEthDepositAction` window. `bridge_moves.py` checks text and type owner (`TYPE_MOVES`).
- bridge-lead review (issue 3917, 2026-12-23): `0x3f0e380` (224 B, constructor) and `0x3f0e460` (520 B, accept wrapper), both from
  bridge-p01, move from bridge to l1-shared. Their only direct caller `0x3691520` (unregistered) loads `l1_vote_tracker` and calls
  both; `0x3f0e460` calls the l1-shared raw signature tracker add `0x368eeb0` (`raw_signature_tracker.rs:231`) with the object
  `0x3f0e380` built (String at +0, L1Map at +0x18, the RawSignatureTracker serializer layout). No bridge function calls either.
  `bridge_moves.py` checks caller, text and callee (`TRACKER_MOVES`); the packets' own README sections give the details.
- bridge-lead review (issue 3917, 2026-12-23): eight `derive(Serialize)` bodies of Bridge2 field types, rebuilt by
  [RE-001-node115-unit-sweep](../RE-001-node115-unit-sweep/README.md) from the bridge module of the
  RE-004-i3908-p02g-order-core-pretty harness, move from foundation/vendored-crates to bridge without a dependency tag:
  `FinishedDeposit` `0x44d4c50`, `0x44d4e00`, `0x5afda20`; `DepositStats` `0x44d54a0`, `0x44d5af0`, `0x5afe610`;
  `EthEventId` `0x5afc930`, `0x5afca70` (labels unchanged). The other `Serialize` bodies of the same types
  (`0x44d50e0`, `0x44d5790`) were already bridge. Six of the eight load the type's serde field keys in order
  (`u s t`, `ms nv ne`, `b t e i`); `0x44d4e00` and `0x44d54a0` load no key text this way and rest on the compiled
  symbol alone. `type-owners.tsv` gives FinishedDeposit and EthEventId to bridge; DepositStats has no serde expecting text,
  so it is not in that table, and the check uses its place as a Bridge2 field in the harness source. The callers are serde
  `collect_seq` instances (foundation/vendored-crates), which say nothing about the owner. `0x5afdc80` (labelled
  FinishedDeposit, "type name not confirmed", from RE-002-node115-harness-rematch-features) is left as it is.
  `bridge_moves.py` checks label, harness type and keys (`SERDE_MOVES`); `RE-001-node115-unit-sweep/recipes.tsv` carries the new owner.
- bridge-lead review (issue 3917, 2026-12-23): six rmp-serde decoder bodies of bridge types from
  [RE-008-alt-global-votes](../RE-008-alt-global-votes/README.md) move from foundation/vendored-crates to bridge and from
  `dep-vendored-crates-06.json` to `fp-bridge.json` (labels unchanged): the EthEventId `any_inner` bodies `0x1b18ec0`,
  `0x31e8440`, `0x48fc5f0` (7,037 B each) and the BridgeEvent `__Visitor::visit_enum` bodies `0x2860910`, `0x443f030`,
  `0x5ae1a80` (789 B each). The `any_inner` bodies are rmp-serde functions, so they keep the `vendored-crates` dependency tag
  (component bridge, no first-party credit); the `visit_enum` bodies are serde-derive code of the bridge type and become first-party bridge. Each
  `any_inner` body loads the field keys `t e i h` that sit just before the text `struct EthEventId with 5 elements`
  and calls the registered bridge EthEventId visitors; each `visit_enum` body has one rmp unit-variant marker check per
  variant (6, as BridgeEvent in the harness). Their callers are rmp-serde and L1Map instances, which say nothing about the
  owner. `bridge_moves.py` checks this (`DECODER_MOVES`).

Three label-only `Chain` candidates were checked through their specialized `variant_seed` callees and relocated variant-name tables (issue #11362). Only `0x268fe60` is `Chain` and moves to constants. `0x23c1930` is `GovCategory` and stays in action-wire; `0x2690710` is `BoleOperation` and moves to exchange. The two mislabels are corrected. The shared 643-byte outer body is only a shape match and is not used as type evidence. See [RE-001-node115-chain-decoder-owners](../RE-001-node115-chain-decoder-owners/README.md).

2026-12-24 (issue #11362): 12 more windows (7,120 B) read the names of `Chain` and move to constants from foundation (5, tagged vendored-crates), action-wire (5),
exchange (1) and dex-registry (1); `0x14bceb0` (3,442 B, `AwsName`) gets its first window. The names each function reads, not its shared outer body, decide:
[RE-015-node115-chain-awsname-decoders](../RE-015-node115-chain-awsname-decoders/README.md). Three `ReferenceOracleKey` serializers (`0x25d67b0`, `0x3671210`, `0x50bc2b0`, 1,977 B)
go from constants to risk ([RE-001-node115-constants-window-owners](../RE-001-node115-constants-window-owners/README.md)). constants now has a function list checked by four
censuses, 58 first-party functions ([RE-015-node115-constants-denominator](../RE-015-node115-constants-denominator/README.md)). The tables here are not regenerated.

2026-12-25 (issue #11362): the 35 other decoders of that packet are tied to their enum types, and 27 windows (15,445 B) move: 10 decoders of ProposalCategory to staking,
9 of BoleOperation to exchange, 5 of SignatureTrackerName to action-wire, 3 of DexDisabledState to dex-registry. `0x23c1930` above is ProposalCategory, not `GovCategory`,
so it now moves to staking too. The row of SignatureTrackerName in `type-owners.tsv` (consensus, reviewed) is contradicted: its only holder is
`VoteGlobalAction` (`l1/src/action/vote_global.rs`), and l1 cannot hold a type of the node crate. See
[RE-001-node115-unit-enum-type-ties](../RE-001-node115-unit-enum-type-ties/README.md).

2026-12-25 (issue #11362), first batch of rule 1 (*Dependency tag on derived code* above): **232 windows (848,481 B) lose their `vendored-crates` tag** and
belong to the owner of their type. It is every tagged window of the registry whose own code names a type with basis `file`, except three (below).
Each function loads the length error of exactly one type, and a panic Location names the source file of that type.
[tag_moves.py](tag_moves.py) derives [tag-moves.tsv](tag-moves.tsv) (extent, digest, text, file, old and new owner) and checks it; callers are not used.

| Source file | Windows | Bytes | Before | Now |
| --- | ---: | ---: | --- | --- |
| `l1/src/action/vote_global.rs` | 189 | 540,639 | foundation 134, action-wire 55 | action-wire |
| `l1/src/action/user_outcome.rs` | 8 | 28,289 | action-wire | action-wire |
| `l1/src/action/withdraw3.rs`, `vault_transfer.rs` | 10 | 53,836 | foundation | action-wire |
| `l1/src/clearinghouse/oracle/`, `spot_clearinghouse.rs` | 8 | 111,419 | risk | risk |
| `l1/src/raw_signature_tracker.rs`, `hyperliquidity.rs` | 8 | 35,834 | l1-shared | l1-shared |
| `l1/src/spot_meta.rs` | 1 | 30,958 | assets | assets |
| `l1/src/abci/hash_signature_tracker.rs` | 2 | 19,266 | foundation | abci |
| `l1/src/staking.rs` | 2 | 17,312 | staking | staking |
| `node/src/gossip_config.rs` | 1 | 8,702 | foundation | node-runtime |
| `base/src/time.rs` | 3 | 2,226 | foundation | foundation |

- No window is added and no comparison result changes. The bytes move from dependency credit to first-party credit, 451,666 of them out of foundation.
- **Three windows that the rule also selects keep their tag**, because another packet reviewed them one by one: `0x17785d0` (`StaticConfig`, tagged on
  purpose by the constants list) and the `RawSignatureTracker` decoders `0x1e68620` and `0x1f89dd0`. RE-001-node115-foundation-serde-dependency-tags
  tagged those two with 62 others on 2026-12-23, because "the tag follows the symbol" of a library generic. That is the opposite of rule 1. The six
  sibling decoders of `RawSignatureTracker` are untagged here, so one of the two rules has to give way; the maintainer decides which.
- 1,070 windows of `proposed-moves.tsv` still carry a tag. Basis of their type: `payload` 428 (1,931,407 B), `reviewed` 448 (1,425,247 B),
  `payload-part` 67, `split` 80, `pattern` 33, `layer` 12, and two others (`0x17785d0` above and one by Location). The first two are proved classes and come next.

2026-12-25 (issue #11362): 14 decoders (55,524 B) listed in `moved-windows.tsv` no longer had the owner of their last row, although no review had changed
them; later commits wrote back an older copy of a registry file. They have their reviewed owner again:

| Windows | Undone by | Owner restored |
| --- | --- | --- |
| `0x19119f0`, `0x1dffc60`, `0x1e02230`, `0x1f28d90`, `0x1f469c0`, `0x1f9d710`, `0x2090cc0`, `0x3a1b0b0`, `0x4a6c710` | merge af1dc4c376, which brought an older `fp-action-wire.json` | exchange |
| `0x1e53e00`, `0x1f14f70`, `0x1f47e20`, `0x1f7ae10` | 7f5a88f2ca, which rewrote `vendored-p05-json-access.json` for a new window | orderbook |
| `0x1ee7330` ("struct PerpDex with 4 elements", `l1/src/dex_registry/perp_dex.rs`) | not found in the last 60 changes of `fp-exchange.json` | dex-registry |

`0x1768aa0` also differs from its last row, and is right as it stands: 2f5002fa4b moved it from rust-alloc to rust-core on purpose and added no row here.
The copy search keeps reviewed copies in place by itself (rule `recorded-move`); a commit that writes back an old registry file can still undo a move.

`moved-windows.tsv` lists every window this packet moved with its old component, dependency tag and label. Packets built before a move select their
inputs by component. `moved.py` `restore()` gives them the registry as they saw it, so their replays still reproduce. These scripts and tests call it:
`RE-001-i3925-vaults-relocations`, `RE-004-node115-assets-mapped-inventory`, `RE-006-i3915-orderbook-relocations-wave1`, `RE-007-i3916-risk-relocations`,
`RE-007-node115-dex-registry-cgu-unwind-identity`, `RE-001-i3928-staking-relocations`, `RE-009-i3910-storage-relocations-wave4`,
`RE-009-i3923-abci-relocations`, `RE-009-i3923-abci-relocations-wave2-115`, `RE-010-i3919-exchange-serialize-relocations`, `RE-010-i3919-exchange-remaining-relocations`, `RE-012-i3927-node-runtime-relocations-wave2`, `RE-002-i3929-wave20-sysroot-peer-relocations`, `RE-002-i3929-wave20-serde-peer-relocations`, `RE-009-i3928-staking-relocations-wave2-115`, `RE-001-i3917-bridge-relocations-raw-equal`, `RE-006-i3915-orderbook-relocations-raw-equal`, `RE-007-node115-dex-registry-owned-inventory`,
`RE-012-node115-node-runtime-expecting-placements`, and the tests of the alt state decoders, the exact-copy registration, the order-book FDE rebuild,
the abci visitor placement and the node-runtime expecting placements. The staking identity batch 17 test now expects exchange for its one moved window.

## What this does not show

- No inventory is closed. 21,244,610 bytes rest on leads and 1,516,410 bytes have no owner.
- `registered-symbol` and `registered-component` repeat what the registry says. A wrong label stays wrong here unless a type or Location contradicts it.
- The registry owner of a type can itself be a nearest-neighbour choice. 47 types have reviewers under different components.

## Next

1. The owner of action payload types is settled by `payload` above; 79 types are action-wire.
2. The dependency-tag question is settled above.
3. Apply the dependency-tag rule: 1,442 windows (5,086,107 bytes) in `proposed-moves.tsv` keep a tag on derived code of a first-party type.
   The packets that select those windows by component must replay through `moved.py` first.
4. Settle the 7 `payload-part` and the 6 remaining `pattern` types, and the 328 `unsettled type` windows that wait on them and on the 47 `split` types.
5. The 274 `label and component disagree` windows: 268 have no type in their own code (see `label-review.tsv`); they need another kind of evidence.
6. Define action-dispatch by something the binary shows, or fold it into exchange.
7. Compare the uncompared proved functions, 4,534,573 bytes, which now have an owner.
8. Store `owners.tsv.gz` again (`owners.py`, Git LFS), delete `owners-patch.tsv`, and rebuild the tables for a newer registry.
- l1-shared-lead (issue 3914, 2026-12-25): 18 windows (5,146 B) whose complete set of users belongs to another component move out
  of l1-shared. To action-wire: eight visitors of the key nonce (used only by the readers of struct variant
  FinalizeEvmContractInput::Create) and the MultiSigVecData field visitor 0x2fbdc10. To node-runtime: NodeRole 0x1543ce0,
  0x57c3c90 and 0x1553730. To exchange: 0x24c0ee0 and 0x57f0120. To abci: 0x24c1690, 0x24c3a60, 0x57f14a0 and 0x57f1690. The
  callers are checked in RE-001-i3914-l1-shared-residual-ownership (eighth pass); check_verdicts in l1_shared_moves.py compares
  registry, verdict and moved-windows.tsv. Ids, extents and evidence are unchanged; three labels change their component prefix.
- audit-3929 (issue 3929, 2026-12-25): the hourly copy registration had undone 13 moves. It now reads `moved-windows.tsv`
  (rule `recorded-move` in RE-001-node115-exact-copy-registration), so a move of a `node115-xcopy-*` or `node115-dcopy-*` window needs a
  row here to last. Added the missing row of 0x154f790 (transport to foundation): its direct callers are the foundation latency
  observer constructor 0x1548bb0 and the drop glue 0x154f4c0 of `timing::Timing`.

## Holder rule (2026-12-25)

- Fifteen types that two components claimed follow the one first-party type that holds them in #115 (basis `holder` in type-owners.tsv, `HOLDERS` in
  type_table.py); [RE-001-node115-four-list-owner-moves](../RE-001-node115-four-list-owner-moves/README.md) has the evidence and the moved rows.

## Moves between vaults, action-wire and bridge (issue #3925, 2026-12-25)

- 25 windows (7,393 B) that wait in moves.tsv of [RE-001-node115-vaults-binary-inventory](../RE-001-node115-vaults-binary-inventory/README.md) are moved. The owner under
  the rules is that of effects.tsv in [RE-001-node115-ownership-rules](../RE-001-node115-ownership-rules/README.md) (R1; 24 strong, `0x5597a60` probable). `agreed-vaults-moves.tsv` has old and
  new owner, rule, strength and evidence of each; the rows are also in `moved-windows.tsv`.
- 22 readers and writers of `VaultSpotMode` to vaults (5,043 B, from action-wire; three of them had the tag `vendored-crates`), the two writers of the child vault record of an action
  `0x27690d0` and `0x53cde80` to action-wire (852 B), and the withdraw3 handler `0x5597a60` to bridge (1,498 B).
- `agreed_vaults_moves.py --check` reads the evidence again from #115: the three name tables `D`, `U` and all their users, the callers, the stored letters and keys, and the
  shape of the three withdraw3 instances. That the enum with the variants `D` and `U` is VaultSpotMode is an inference: three functions hold that name together with a table. The eight writers
  hold only the letters; that they write this enum and no other one with the same two names is part of the same inference.
- Ids, extents, digests, bodies, relocation fields and evidence did not change. The label of `0x4515ea0` did: RE-001-node115-exact-copy-registration writes the rule `recorded-move` into it
  (old label in `moved-windows.tsv`). The other labels still say what they said, for example `Serialize for Side` on the eight writers. A move is no match and changes no gate.

## Slice 1 Settlements & Conflict Audit (Issue #11362)

Binary-grounded Slice 1 audit generated by `slice1_settlements.py` against node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) at registry commit `164fdce5c1`:

- **Type settlements (`slice1-type-settlements.tsv`)**: **85 types** settled (all 74 live unsettled serde types in `type-owners.tsv` + 11 recently-settled/reviewed audits including `EvmContract`, `UserData`, `GossipPriorityGasAuctionChange`, `GrowthMode`, `Share`, `UniqueKeyState`).
- **Rule 1 dependency-tag conflicts (`slice1-dep-conflicts.tsv`)**: **488** remaining live windows (`1,553,153` B; `320 ready-proved`, `165 ready-after-type-settlement`, `3 ready-own-location`; `483` with verified RIP-relative derive-string load VAs; down from 1,535 at `c40be66039`).
- **Drop-glue conflicts (`slice1-drop-glue.tsv`)**: **74** live windows (`15,192` B), all verified at `.data.rel.ro` vtable slot 0 (`proposed_dependency: rust-core`).
- **Post-settlement other-component contradictions (`slice1-other-component.tsv`)**: **284** non-dependency windows (`597,044` B) disagreeing with settled type owners.
- **Verification**: `slice1_settlements.py --check` (3/3 negative controls rejected) and `tests/test_i11362_slice1_115.py`.

## Slice 1 Lower-VA (< 0x4000000) Ownership Resolution (Issue #11362)

Symmetric mirror of `RE-001-i11362-upper-va-owners-w2` across the `0x4000000` VA boundary,
generated deterministically by `slice1_lower_owners.py` against node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
at registry commit `92d195d997`:

- **Lower-VA registered unknowns (`slice1-lower-registered-unknowns.tsv`)**: **271 / 271** resolved (**0** remaining unknown; `48,610` B) via verified packet symbols (including `0x1774e40` -> `component:constants`, `0x16a0990` -> `crate:ethers_core`, `0x2aaf1c0` -> `sysroot:core`, `anyhow`, `futures_task`, `tracing_core`, `alloy_primitives`, `alloy_rlp`, `jsonrpsee_core`, `hyper`, `tokio`, `rmp_serde`, `rayon_core`), `dependency_identity`, copy/twin provenance, and `derived-visitor-type`.
- **Lower-VA open double-claims (`slice1-lower-double-claims.tsv`)**: **55 / 55** reconciled to a unique owner (`165,105` B, **0 double-counting**).
- **Lower-VA unregistered unknowns (`slice1-lower-unregistered-unknowns.tsv`)**: **61 / 61** accounted for (`95,621` B): **37** resolved with binary evidence and **24** documented with explicit written static-indeterminacy reasons.
- **Verification**: `slice1_lower_owners.py --check`, `--self-test` (1 positive + 5/5 negative controls), and `tests/test_i11362_lower_va_owners_w1_115.py`.

## Five foundation rows that are orderbook code (issues #11362 and #3915, 2026-12-26)

`0x23fdb60`, `0x2d331a0`, `0x2d33e50` (proved) and `0x2d2fa80`, `0x2d301b0` (probable) go from foundation to orderbook, 13,584 bytes, without a
dependency tag. Their receivers are a `Book` (`0x23fdb60`) and a `TwapTracker` (the other four). The decisions, their evidence and the review are in
[RE-001-i11362-double-listed-owners](../RE-001-i11362-double-listed-owners/README.md); the rows are the tail of `moved-windows.tsv`. Ids, labels,
extents, bodies and evidence did not change. A move is no match and changes no gate.

## One transport row that is consensus code (2026-12-27)

`0x595ec00` (1,751 bytes, the byte limiter per validator that consensus/server.rs:530 calls) goes from transport to consensus, without a dependency
tag. Its window was registered with the owner of an older packet, [RE-001-foundation-peer-tracker](../RE-001-foundation-peer-tracker/README.md). The
reviewed ruling in [RE-001-node115-open-lead-rulings](../RE-001-node115-open-lead-rulings/README.md) and the function list of
[RE-008-node115-consensus-binary-inventory](../RE-008-node115-consensus-binary-inventory/README.md) give it to consensus, and the transport list does
not count it. The row is the last one of `moved-windows.tsv`. Id, label, extent, body and evidence did not change. A move is no match and changes no gate.
