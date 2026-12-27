# Rules: who owns a function of node #115

Use them in this order; the first rule that applies decides. Per function the answer is in [effects.tsv](effects.tsv), in [answers.tsv](answers.tsv) for the 1,024 functions that another session asked about, and in
[answers-round-3.tsv](answers-round-3.tsv) for the 1,108 of round three.
A label in the registry or a caller is never evidence, for no component.

**Strength.** *strong*: the body itself shows it. *probable*: one good sign, or a reviewed reading. *weak*: anything else. A weak row never changes an owner and never counts as
proof of ownership. Where the evidence is a type, the strength is the weaker of "the body shows the type" and "the type belongs to the component".
A better guess that is only weak goes into the column `lead`, not into the owner.

**R1. Type.** A body that holds the derive text of a type, passes its type name, or writes, reads or compares its whole field or variant set belongs to the owner of the type.
The library tag on main does not matter. Of several types the outer one decides; if that is not clear, main stays. A label that names a type is not evidence.
A generic wrapper such as `Unvalidated` or `UnvalidatedCollection` is the outer type of the code that reads or writes it, so that code is foundation whatever the wrapper holds. Only T3 looks through it.
A type that shows only behind a vtable or in a callee makes the row probable at most. A whole field or variant set without the name of the type is strong only if some body holds the name with exactly this set and no other type has it.

**R2. Library shapes.** They are library in every component alike.
- *Drop glue* → `foundation/rust-core`, by the body, not by the label: it takes only the pointer (or the pointer with its length), it only calls release code (callees are opened too), and it holds no line, text or type.
  A value that is passed in two registers counts as the pointer. Work that a library type does in its own `Drop` (closing a tokio channel, waking a task, releasing a timer) stays drop glue, but only *probable*.
  A hand-written `Drop` that does other work (the 16 that write a last record with `0x14c3950`) stays with its type. `entry`, `next`, `reset` and `push` are not drop glue.
- *One-key field writer* → `foundation/vendored-crates`: it writes one key and hands the value on. If it also writes a second key, a struct header or the fields of the value, or holds a derive text or passes a type name, use R1.
- *A serde body that only passes a visitor on*, and `collect_seq`, `from_iter`, `retain`, sort and the like without a first-party line, text, key or type → the crate they come from.

- *Library code on a record of a module.* If it calls the record's `Clone` as a separate body, it is library (precedent `0x23233c0`). If the clone is inlined, use R2b, but only if the body handles every field of a layout that a writer of the type shows
  and that no other known type has; a text and some plain bytes are not enough. The record's own `Clone` as a separate body is R1, probable. If an equal body clones the record of another owner or of an unnamed type, all of them are library.

**R2b. Library body with a first-party closure or visitor inlined** → the owner of the closure or visitor, at most probable, and only if it shows a type, a field set or a line that stays at home.

**R3. Generic code of the base crate** → `foundation`, also outside the base part of `.text` (`0x14c2a40..0x15ed954`). It is recognised by a base line (`u.rs:531`, `bucket_guard.rs:118`,
`file_mod_time_tracker.rs:119`), by the text `duplicate key` of the map visitors, or by the instructions of a base body. This is a convention: probable, strong only inside the base part or for an equal
body of it. It does not hold if the body also shows a key, type or text of another component or calls its functions; then main stays. Exceptions: map visitors, and the
typed file readers and writers, may call the serde code of their type.

**R4. Method** → the owner of the type of its receiver, whoever calls it. A step that only such methods call is a lead.
A proved receiver (field offsets, map key, a published decision) beats the place in the code.
- *The state `Exchange` and its first field.* `Exchange` begins with `Locus`, and `Locus` with `Context` (0x80 bytes). In the writers of the state all fields of `Locus` lie below `+0xba0`, and the lowest field of `Exchange` itself is `+0xba0` (`0x5480950`).
  There is a second layout: every field from `+0x7c0` up is 0xb70 higher, so its limit is `+0x1710` (`0x5481900`). A body that uses no field from the limit up may work on `Locus`, and its receiver is "Locus or `Exchange`", not proved.
  A field between `+0xba0` and `+0x1710` counts only if the first layout is shown.
- *Reading a field.* The address of a field counts like a read if it is formed from the receiver and then dereferenced or handed on as that field. An address that is only computed does not count. The bare address of the limit is also the end of `Locus`, so it counts only if it is used as the field that stands there.
- *Receiver proved through callers* (decided on 2026-12-27 by the holders of exchange, of assets and vaults, and of these rules): probable at most, and only if all of this holds.
  Every direct caller passes a pointer that is itself proved as `Exchange`, unchanged, and the instruction is cited; the address of the callee stands in no table (a slot that is used only for `call [rip+...]` is a call, not a table, and its callers count); the callee uses a field from the limit up; R1 to R3 do not apply to it; no first-party line that stays at home contradicts.
  Chains count in both directions, with the same conditions at every step. Up: a caller may itself be proved by its callers, if every branch ends at a body that is proved by itself, without a circle.
  Down: a body that hands its receiver, unchanged, to a body that is itself proved as `Exchange` has the same receiver. No type that begins with `Exchange` is known; the holder of the state keeps it behind a pointer (`0x54809c1`).
  This proves the type of the pointer. The owner of a caller is still no evidence (R6). If a condition fails, R7 holds.

**R5a. Own line.** A function whose first-party lines that stay at home all belong to one component → that component, by the path rule of `research/components.json`.
Strong if none of its source files travels, else probable. A published reading that puts the function into another module makes it undecided.
- A line *travels* if its file is in `base/`, `global_constants/`, `l1/src/qtys/` or `l1/src/asset/`, or if the functions that hold it also hold own lines of at least two other
  components, in at least three different sets. [travelling-lines.tsv](travelling-lines.tsv) is the one list for R2b, R3, R5a and R5. A travelling line alone proves nothing.

**P. Published ruling.** Without an answer so far, a *proof* or *strong* row of RE-001-node115-open-lead-rulings decides, unless its basis is place or callers (`order-bracket`, `type-bracket`, `lock-hop`): those are leads.

**R5. Place** is a lead, never an owner. It may be used if the nearest functions with own lines on both sides are of one component, at most 20,000 bytes lie between them besides the function,
and not more than half of the registered first-party functions between them have another owner. It shows the module, not the component.

**R6. Callers** are a lead, never an owner, also if every caller has the same owner.

**R7. Otherwise** the owner on main stays, weak. Without a window the function stays undecided. "Main registers it" is not evidence.

**Equal bodies get equal answers,** over the whole registry and all components. Equal means: same masked code and length, and same masked callees, keys, types, texts and first-party lines.
Two bodies that show nothing themselves are not equal if a deeper callee shows another type: the 24 bodies of 341 bytes around `0x2861470` serve several enums. The strongest answer holds for all copies. If the best answers contradict each other, main stays, and the group is in [equal-body-conflicts.tsv](equal-body-conflicts.tsv).

## Owner of a type

- **T1** A body of the type stands in the base part of `.text` → foundation.
- **T2** Its *writers* stand between code of one component on both sides, within 20,000 bytes, in at least two units. Readers do not count: their order says nothing.
- **File** Only if T1 and T2 are silent or agree with it: the type's own source file (decided on 2026-12-27). It counts if a method with the type as its receiver, or the type's own reader or writer, holds a line of the file, or if such a method is inlined and its line stands at the exact field of the type.
  A file name that fits is not enough, and neither is a body that only takes a value of the type: the full field set of `Position` is also read beside a line of `info_server/src/f_types/position.rs`. If two files carry the name, the step is silent unless only one of them has such a method.
  A file that counts is strong; if T3 contradicts it, the type is probable at most.
- **T3** Only if T1, T2 and the file are silent or agree with it: all types that hold it have one owner. A named container with a source file of its own (`Books`, `Clearinghouses`, `PerpDexs`) is a holder. The owner of a holder comes from T1 to T4 again, not straight from the table. A generic wrapper is not a holder: the type that holds the wrapper is. An undecided holder gives no owner.
  *Message carriers* do not count as holders: `Action`, `DelayedAction`, `DelayedActionId`, `DelayedActionBroadcaster`, `MultiSigPayload`.
  *State carriers* store values of every component: `Exchange`, `ExchangeMisc`, `Locus`, `AbciStateDe`. If one of them holds the type directly, T3 is silent, whatever the other holders are, and T4 decides.
- **T3 alone moves nothing** (decided on 2026-12-27 by the holders of all components). An owner that rests on T3 alone is named in the tables as probable. A registry row moves to it only with a second sign that does not rest on the same holder or chain:
  the type's own file, a T2 unit whose neighbours on both sides do not rest on that chain (the holder's own file is part of the chain; one such unit is enough beside T3), or a method with the type as receiver and an own line. A full reading of a body counts only if it shows such a sign: an own source line, or a proved receiver whose owner is decided without T3.
  Two holders on one chain are one sign. Until then the table names the owner and main stays. Rows already moved on T3 alone stay where they are and are marked; they move only if a reading refutes the owner.
  In the tables the column `change` says what the rules name, not that the registry row was moved.
- **T4** Only if T1 to T3 are silent, `type-owners.tsv`: basis `path`, `payload`, `binary` is strong, any other basis probable (`file` too, since the step *File* decides what a file proves), except `reviewed`.
  **`reviewed` gives no owner** (2026-12-27). It only says that the functions we registered for the type carry one component. That is our own filing, so a proof through it is circular. It is no ground for a neighbour (T2) or a holder (T3) either.
  A type with this basis and without T1, T2, a file or T3 is undecided, its functions stay on main (R7), and the filing may be a lead only if something else points the same way.

**T2 ranks before T3.** T2 looks at where the writers of the type itself stand, T3 only at who uses the type. `SpotMeta` is the check case: its own file `l1/src/spot_meta.rs` is in #115 and agrees with T2, not with T3.
The ranking holds for every type; three have the contradiction: `SpotMeta` and `GrowthMode` are assets, `OrderTypeWire` is orderbook. A type with a T2 answer and a contradicting T3 is never strong.
No type with an own source file contradicts its T1 or T2 answer; a check of the 46 types with the basis `file` found no case. T2 seldom speaks for them (`Position`, `SpotClearinghouse`), so this supports the ranking only weakly. `VaultTransferAction` rests on neighbours with the basis `payload` and was not checked again.
For `SpotMeta` two of the three units have neighbours whose owner rests on our own registrations only; without them its file carries the answer (assets, probable).

**State carriers, applied to every type.** `Hip3CrossMarginTradingMode`, `LiquidationCounters`, `UserAbstraction` and `TwapTracker` had only their reviewed table row and are undecided since 2026-12-27. `ErrDurGuard` loses its owner: the table row names none.
`ActionDelayer` is undecided: only `Exchange` holds it, and the basis of its table row is that same holder. `DelayedAction`, held by it alone, had action-wire by its reviewed row and is undecided too.

**An own source file against T3: settled on 2026-12-27.** The file ranks before T3, see the step *File*. `Clearinghouse` is risk and `PerpMeta` assets, both probable, because their holders say otherwise.
`MarginTableSerde` has no such method, but its two writers `0x274e5a0` and `0x38b5970` stand among risk code on both sides (T2); its holder `PerpMeta` says assets, so it is risk, probable. `SignatureTracker` loses the owner consensus: no body on it holds a line of `node/src/consensus/signature_tracker.rs`; undecided, lead l1-shared.
Of the 46 types with a source file 31 keep owner and strength. `BookOrder`, `EvmDbSerde`, `EvmState`, `OracleKind`, `PerpDex`, `PositionMap`, `RawVlm`, `SpotClearinghouse`, `StaticConfig` and `SubAccount` keep the owner and are probable, because no body with the type as receiver holds a line of the file, or T3 contradicts it.

**T3 against a reviewed row: settled on 2026-12-27.** A reviewed row is no evidence, so it cannot contradict T3; see the section on the basis `reviewed` below. T3 alone stays probable: against types with a source file it was wrong in 3 of 15 cases.

T2 or T3 alone is probable. Strong needs two of T1, T2, T3. One name with two field sets is two types; `UserState`, `UserStates`, `User`, `Token` and `Signature` are decided by keys or reader only.
Decisions that differ from the table of before: [types.tsv](types.tsv).

### The types with the basis `reviewed`, checked against the binary on 2026-12-27

285 types (23 strong, 85 probable, 177 undecided). Every row of [types.tsv](types.tsv) that names one has the addresses. No owner of the old table was used as a ground; five readers worked on parts, a script (T2 and T3 in rounds until
nothing changed) joined them, two others tried to refute the result, and a last one read every point where these differed. 29 types have another owner than the table said:

| from | to | types |
|---|---|---|
| abci | l1-shared | `ColdHardQuorumPolicy` `NoopHardQuorumPolicy` `QuorumStatus` |
| abci | staking | `L1TxHash` |
| assets | action-wire | `RegisterAssetRequest` `RegisterAssetRequest2` |
| assets | risk | `TokenGenesis` `UsdcBigSpotNtl` `UsdcNtlScaleSerde` |
| consensus | action-wire | `SignatureTrackerName` |
| evm | action-wire | `EvmEscrowLimits` |
| exchange | action-wire | `RawRateCurve` |
| exchange | assets | `Aqav2DailyInterestRecord` `OutcomeTracker` `QuestionSpec` `Template` `TemplateRole` `TemplateTracker` |
| exchange | l1-shared | `UserTokenLegState` |
| exchange | risk | `AbstractionReturns` `SettledOutcomeHistory` `SettledOutcomeSpec` `SettledQuestion` `SettledQuestionSpec` |
| fees | risk | `AddCrossScaledVlm` `DailyScaledVlms` `ScaledAndRawVlm` |
| l1-shared | staking | `NRounds` |
| orderbook | risk | `OpenOrderTracker` |

- **Holders that write.** A newtype inside a payload is held by the type that writes it, also if the body only passes the name inside `Unvalidated`. `UserOutcomeAction` holds `Outcome` and `Question` that way (`0x28fbc00`), `OrderWireSerde` and `Cancel` hold `AssetWire`,
  `ValidatorL1VoteAction` holds `TokenName`, `UnvalidatedReferenceOracleConfigChange` holds `ReferenceOracleMode`. All five types are undecided.
- **T2 and T3 are one sign, not two,** if the neighbours have their owner by T3 from the very type that holds the type in question. `Delegation`, `EpochDelegation`, `TokenGenesis`, `SetBole` and others are probable for that reason.
- This settles the point "T3 against the table" for `TokenGenesis`, `UsdcNtlScaleSerde`, `UsdcBigSpotNtl` (risk), `NRounds` (staking), `OutcomeTracker` (assets), all probable; `Outcome`, `Side`, `FpDecimal`, `Hardfork` and `RawHash` are undecided.
- `MarginMode`, `EvmContract` and the other types that rested on a table row and have T2 keep what T2 says. The state carriers silence T3, and a `reviewed` row decides nothing any more: `Hip3CrossMarginTradingMode`, `LiquidationCounters`, `UserAbstraction`, `TwapTracker` and `DelayedAction` are undecided.
- A generic wrapper stays foundation by R1. That is a rule: nothing in the binary shows it.
- **`BolePool` has no owner by evidence.** The line `l1/src/bole/user_state.rs:239` in `0x5491190` is a call on a `Reserve` out of the map at pool+0x58; it stands at no field of the pool. `RateCurve`, `ReserveIndex`, `BackstopLiquidator`, `BackstopLiquidatorTokenParams`,
  `LegMap`, `BoleToken` and `FpDecimal` hang on the pool and are undecided too, lead l1-shared. `UserTokenLegState` does not: the bole `UserState` is the receiver of `0x548ebd0`, which holds that line.
- `MarginTierSerde` is risk by T2 in two units. The same neighbours decide its holder `MarginTableSerde`, so the two are one sign.
- *Weak points.* Most probable owners rest on T3 alone. Holders were found through direct calls and relocated pointers only.
- Types outside the 285 that rested on one of them were not decided again, for example `DeployerState`, `ValidatorL1VoteAction`, `ActionTracker` and `SetSubDeployerInput`.

## Single decisions

| functions | owner | rule |
|---|---|---|
| `0x2bef4a0` `0x54cb650` `0x54cb960` (tag-52 lookups) | vaults, strong | R4: decided in RE-007-i3920-ownership-decisions; the place says exchange and yields. The selected Vault goes as receiver to `0x44ad030`, and the lookup does nothing more with the state after that call. A distribution handler (below) goes on using the state after its vault call, so it is not a tag-52 case |
| `0x2c68bb0` `0x55f3d50` `0x55f4020` (TokenDelegate) | staking, probable | R4: they work on the staking state; the place says exchange and yields. `0x2c68e80` was listed with them and is R7 since 2026-12-27: it only looks up `user_to_evm_state` |
| eight bodies with `bole/user_state.rs:239`: `0x2bb52a0` `0x2bb7270` `0x2bb98a0` `0x548ebd0` `0x5491190` `0x2c62820` `0x55defd0` `0x55e16d0` | l1-shared, probable | R5a, one path rule for all eight |
| `0x2bb68e0` `0x2bba100` `0x548f430` `0x5490660` | l1-shared, probable | P |
| `0x2c61630` `0x2c61b30` `0x2c62590` | undecided | leads exchange and l1-shared |
| `0x2c619b0` `0x2c622f0` `0x55debb0` `0x55ded30` | assets as on main, weak | R7 |
| createVault handlers `0x2bdd3b0` `0x54a45a0` `0x54a4cb0` | exchange, probable | R4: the receiver is the state `Exchange`, and the record they build is the capture of a closure whose body (`0x2c3d6a0` `0x559ac10` `0x559e900`) holds `l1/src/exchange/impl_vault.rs:154:63`; RE-001-i3925-vaults-handler-owners. Decided on 2026-12-26 with the holder of exchange, who confirmed the calls and the line. That the record is the argument rests on that packet and its reviewer |
| vault distribution from an action `0x2bddac0` `0x54a53c0` `0x54a6000`, no window | exchange, probable | R4: the same state, used at 9, 14 and 14 offsets after `Vault::distribute` has returned; same packet. Their own first-party lines are only `qtys/impl_ntl.rs` and `dex_registry/clearinghouses.rs`, which travel and prove nothing |
| account wrappers `0x5591200` `0x558f9e0` | exchange, probable | R4: the same step on the same state as `0x2c3c800`, between a createVault handler and its closure body. Not by equal bodies: 1,072 bytes against 891, and only `0x2c3c800` holds `exchange/impl_abstraction.rs:279`. Their only first-party line is `dex_registry/clearinghouses.rs:11:29`, an inlined guard that the tag-52 ruling sets aside too |
| `0x46dba10`, `0x3694920`, admission `0x4d907c0` `0x4d909b0` `0x2bdb230` | as on main, weak, or undecided without a window | R7 |
| `0x2248b10` `0x413fd30` `0x52962f0` | `foundation/vendored-crates`, strong | R2: a list writer that hands every row to a separate writer. They were vaults by R2b until 2026-12-27 |
| `0x529bdc0` | l1-shared as on main, weak | R7: it writes `usdtUsdcPx` and `nativePx`, so it is not library, but the element type is not known |
| `0x4773b90` | transport, strong | R1: writes `bucket_limit_mult_threshold` |
| `0x3691520` | staking, strong | R4 |
| `0x39480a0` | action-wire, probable | R1: it loads the name table `0x6491ec8` (b, c), which `0x4686df0` passes together with the name `SetUsdcRouting`. `UsdcRouting` of `Bridge2` is another type and has its own table in this unit, `0x648a658`; it stays with bridge |
| `0x3f7acf0` `0x3f7bcc0` `0x1e208d0` `0x3fb8c80` `0x3fbb040` `0x1e215b0`, and their copy `0x1deea60` | as on main, open | equal bodies of `UsdcRouting` (bridge) and `SetUsdcRouting` (action-wire) |
| 21 bodies of 341 bytes that look like `0x2861470`, without `0x2861470` `0x44403d0` `0x4d61060` | as on main, weak | R7: they serve other enums than `VaultSpotMode` |
| ten `visit_enum` and `Deserialize` bodies of `BoleOperation` | exchange as on main, weak | R7: equal to bodies for `Chain` and `ProposalCategory` |
| `0x1bdd100` `0x32ab7a0` `0x4ac1940`, readers of `ActionDelayer` | exchange as on main, open | the outer type is undecided |
| twelve name visitors of `SetBole`: `0x286c9d0` `0x286cc60` `0x286cef0` `0x286d0c0` `0x4682ab0` `0x4682d40` `0x4682fd0` `0x46831b0` `0x4699090` `0x288f7f0` `0x534dbc0` `0x534de50` | action-wire, probable | R1: they hand the array of the 18 variants, or of the 9 fields of `SetBole::Reserve`, to the unknown-name error |
| `0x525b610` | foundation/rust-core, strong | R2: drop glue by the body, whatever its label says |

## Corrections of 26 December 2026

Three readers checked 1,076 proposed owner changes against these tables, a fourth tried to refute them. No rule is changed. 332 rows of `effects.tsv` applied the rules wrongly or gave a wrong reason:
95 get another owner, 212 another strength only, 25 another reason only. Static reading; most rows were settled by references and comparisons, not read line by line.

| what was wrong | why | now |
|---|---|---|
| `0x4228a70` `0x53d4e10`: foundation, strong; group 7 of the equal bodies | The body prints `User(`, and `User` is decided by keys or reader only. The ten bodies of group 7 print different texts (`User(`, `CValidator(`, `CSigner(`, `Broadcaster(`, `Validator(`), so they were never equal | main stays (R7), also for their one equal copy `0x24a64c0` (consensus), which has no row. Group 7 is removed, the other numbers stay |
| `0x1833a90` `0x183d900` `0x2fb9d30` `0x2fc4660` `0x480bcc0` `0x48159e0`: staking, strong | The only evidence was the caller (R6). The bodies show no key, text or type | main stays (R7), lead staking |
| 59 bodies of an ordered map as foundation, 20 of them strong, because other instances are registered there (`0x3c6d040` because it repeats `0x3c6d260`) | A label is no evidence. None holds a base line or the text `duplicate key`, and no body of the base part has the same sequence of instructions, so R3 does not hold | main stays (R7), lead foundation; the rows say "so R3 does not hold". `0x2cad330` stays foundation: it holds `base/src/l1_map/entry.rs:64` |
| 43 wrappers of the limited Debug output, called equal to `0x14ce4e0` | None is: the formatter differs. Seven equal another wrapper of the base part, `0x14ce5e0` or `0x14ce8e0` | strong: `0x2600090` `0x2600210` `0x2600890` `0x41ca800` `0x5829da0` `0x5829ea0` `0x582a1a0`. Probable, also where the formatter prints a type without a decided owner: `0x2600490` `0x2600690` `0x2600790` `0x41ca180` `0x41ca380` `0x41ca500` `0x41ca980` `0x41cab80` `0x5829720` `0x58297a0` `0x58298a0` `0x5829aa0` `0x5829b20` `0x5829ba0` `0x5829ca0` `0x5829d20` `0x5829fa0` `0x582a020` `0x582a0a0` `0x582a2a0`. Main stays, because the formatter is that of a type of another component: `0x41ca200` `0x41ca280` `0x41ca400` `0x41ca480` `0x41ca600` `0x41ca680` `0x41ca880` `0x41caa00` `0x41caa80` `0x41cab00` `0x41cac00` `0x5829820` `0x58299a0` `0x5829a20` `0x5829c20` `0x582a120` |
| `0x282fc30` `0x520cd30` as one-key writers | They pass the type name `Address` | foundation, R1 |
| `0x28b53c0` `0x4d7d8b0` as one-key writers | They write a struct header: the whole `ValidatorL1StreamTracker` | exchange, probable |
| `0x22ebc70` as one-key writer | It writes the braces: the whole `AbciStateDe` | abci as on main, R1, probable |
| `0x5278fd0` as plain `collect_seq` | It writes the variant `Ip` and calls the writer of `NodeIp` | transport, R2b, probable. `0x2223fa0` and `0x4186170` (no row) have the same answer |
| `0x3d5c5d0`; `0x3d99000` `0x3d99730` and five copies | `partition_point` is core, `Vec::dedup_by` is alloc | `foundation/rust-core`; `foundation/rust-alloc` |
| `0x23180c0`, `0x3676a30`: no answer | `Vec::dedup_by`; a method of `RawSignatureTracker` | `foundation/rust-alloc`, probable; l1-shared, R4, probable |
| `0x29f5610`: foundation/rust-core by a published ruling | The ruling rests on place, and the body is arithmetic, not drop glue | undecided |
| `0x23233c0` `0x5b487c0` `0x5b89610`: the same ruling | Right owner, but place is no evidence. The bodies are a clone and a `from_iter` of a `Vec` | same owner by R2 |
| 104 rows of drop glue, strong | 88 reach first-party `Drop` code (singleton, lock registry, record writer), 16 the `Drop` work of timers, permits, channels or a RocksDB handle. R2 says probable for that | probable, same owner |
| 58 rows of `TokenGenesis`, `UsdcNtlScaleSerde`, `UsdcBigSpotNtl`, `Side`, `FpDecimal`, `NRounds`, `RawHash` and `OutcomeTracker`, strong | T4 is strong only if T3 is silent, and here it contradicts the table ("Not settled" above) | probable, same owner |
| `HashHardQuorum`, probable by T4 | T2 and T3 both speak, for abci | strong; new row in `types.tsv` |
| 23 rows of `UserState`, {profiles, epoch}, `LatestValue`, `VoteChoice` and `Aqav2TokenInfo`, strong | The body does not name the type, or the type is only probable | probable, same owner |
| 14 rows with a wrong reason | Six types were listed where the body shows one; `RegisterAssetRequest` for `RegisterAssetRequest2`; `0x26a6f30` and `0x3d52b90` name nothing themselves | same answer, other text |

`Side` keeps assets, probable. Its visitors `0x2674470` `0x2674570` `0x3d3f0d0` `0x3d3f1d0` `0x57c1ad0` `0x57c1bd0` are under orderbook on main and have no row here; they need the same answer, together with the other bodies of `Side`.

## How to use the table

- Work from `owner_under_rules`. Rows with scope `peer` (transport, bridge, fees, action-wire on either side) wait for the other session: do not move them. Rows with scope `other` involve
  none of the five lists; they show the same rule at work and were not read one by one.
- `undecided` with a lead: match the body first, then look for evidence of its own. If it must be registered before that, use the lead and say that the owner is a lead.
- `answers.tsv` gives the answer to a proposal: `agree`, `no` with the owner that the rules give, or `open` (main stays). `answers-round-3.tsv` says `yes` if the owner changes, `no` if main stays, `open` if nobody can say yet. An open row is no evidence for the owner on main. Where a function is in several tables they say the same.
- A row here is not a match, not a proof of operands and not progress. Reassigning matched code changes no total of the whole node.
