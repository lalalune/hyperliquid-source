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

**R2. Library shapes.** They are library in every component alike.
- *Drop glue* → `foundation/rust-core`, by the body, not by the label: it takes only the pointer (or the pointer with its length), it only calls release code (callees are opened too), and it holds no line, text or type.
  A value that is passed in two registers counts as the pointer. Work that a library type does in its own `Drop` (closing a tokio channel, waking a task, releasing a timer) stays drop glue, but only *probable*.
  A hand-written `Drop` that does other work (the 16 that write a last record with `0x14c3950`) stays with its type. `entry`, `next`, `reset` and `push` are not drop glue.
- *One-key field writer* → `foundation/vendored-crates`: it writes one key and hands the value on. If it also writes a second key, a struct header or the fields of the value, or holds a derive text or passes a type name, use R1.
- *A serde body that only passes a visitor on*, and `collect_seq`, `from_iter`, `retain`, sort and the like without a first-party line, text, key or type → the crate they come from.

**R2b. Library body with a first-party closure inlined** → the owner of the closure, at most probable, and only if the closure shows a type, a field set or a line that stays at home.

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
  Every direct caller passes a pointer that is itself proved as `Exchange`, unchanged, and the instruction is cited; the address of the callee stands in no table; the callee uses a field from the limit up; R1 to R3 do not apply to it; no first-party line that stays at home contradicts.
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
- **T4** Only if T1 to T3 are silent, `type-owners.tsv`: basis `reviewed`, `file`, `path`, `payload` is strong, any other basis probable.

**T2 ranks before T3.** T2 looks at where the writers of the type itself stand, T3 only at who uses the type. `SpotMeta` is the check case: its own file `l1/src/spot_meta.rs` is in #115 and agrees with T2, not with T3.
The ranking holds for every type; three have the contradiction: `SpotMeta` and `GrowthMode` are assets, `OrderTypeWire` is orderbook. A type with a T2 answer and a contradicting T3 is never strong.
No type with an own source file contradicts its T1 or T2 answer; a check of the 46 types with the basis `file` found no case. T2 seldom speaks for them (`Position`, `VaultTransferAction`, `SpotClearinghouse`), so this supports the ranking only weakly.
For `SpotMeta` two of the three units have neighbours whose owner rests on our own registrations only; without them its file carries the answer (assets, probable).

**State carriers, applied to every type.** `Hip3CrossMarginTradingMode` and `LiquidationCounters` are risk, `UserAbstraction` is exchange, `TwapTracker` is orderbook, each by its reviewed table row. `ErrDurGuard` loses its owner: the table row names none.
`ActionDelayer` is undecided: only `Exchange` holds it, and the basis of its table row is that same holder. `DelayedAction`, held by it alone, keeps action-wire by its reviewed row.

**An own source file against T3: settled on 2026-12-27.** The file ranks before T3, see the step *File*. `Clearinghouse` is risk and `PerpMeta` assets, both probable, because their holders say otherwise.
`MarginTableSerde` has no such method (its file is a good sign for risk, its holder `PerpMeta` says assets) and is undecided, lead risk. `SignatureTracker` loses the owner consensus: no body on it holds a line of `node/src/consensus/signature_tracker.rs`; undecided, lead l1-shared.
The rows of `effects.tsv` follow in a later commit; until then a row that rests on one of these four types counts as this paragraph says.

**Not settled: T3 against the table.** One point that no decision covers; the owners stay as they were.
- *Reviewed rows that T3 contradicts.* `TokenGenesis`, `UsdcNtlScaleSerde` and `UsdcBigSpotNtl` (assets, T3 risk), `Side` (assets, T3 orderbook), `FpDecimal` (l1-shared, T3 exchange), `NRounds` (l1-shared, T3 staking), `Hardfork` (node-runtime by a split, T3 l1-shared), `RawHash` (foundation, T3 abci),
  `Hip3DeployerFee` (dex-registry, T3 risk; no row rests on it), `OutcomeTracker` and `Outcome` (exchange, T3 assets, because `SpotMeta` alone holds `OutcomeTracker`). `DeployerState` follows its only holder `OutcomeTracker`: exchange while the table row counts, assets if T3 does.
  Their holders were walked for the first time now. None of them is changed here: all have the same contradiction, T3 agrees with the reviewed table in only about two of three cases, and it is wrong for `SpotMeta` and `PerpMeta`.

T2 or T3 alone is probable. Strong needs two of T1, T2, T3. One name with two field sets is two types; `UserState`, `UserStates`, `User`, `Token` and `Signature` are decided by keys or reader only.
Decisions that differ from the table of before: [types.tsv](types.tsv).

## Single decisions

| functions | owner | rule |
|---|---|---|
| `0x2bef4a0` `0x54cb650` `0x54cb960` (tag-52 lookups) | vaults, strong | R4: decided in RE-007-i3920-ownership-decisions; the place says exchange and yields. The selected Vault goes as receiver to `0x44ad030`, and the lookup does nothing more with the state after that call. A distribution handler (below) goes on using the state after its vault call, so it is not a tag-52 case |
| `0x2c68bb0` `0x55f3d50` `0x55f4020` `0x2c68e80` (TokenDelegate) | staking, probable | R4: they work on the staking state; the place says exchange and yields |
| eight bodies with `bole/user_state.rs:239`: `0x2bb52a0` `0x2bb7270` `0x2bb98a0` `0x548ebd0` `0x5491190` `0x2c62820` `0x55defd0` `0x55e16d0` | l1-shared, probable | R5a, one path rule for all eight |
| `0x2bb68e0` `0x2bba100` `0x548f430` `0x5490660` | l1-shared, probable | P |
| `0x2c61630` `0x2c61b30` `0x2c62590` | undecided | leads exchange and l1-shared |
| `0x2c619b0` `0x2c622f0` `0x55debb0` `0x55ded30` | assets as on main, weak | R7 |
| createVault handlers `0x2bdd3b0` `0x54a45a0` `0x54a4cb0` | exchange, probable | R4: the receiver is the state `Exchange`, and the record they build is the capture of a closure whose body (`0x2c3d6a0` `0x559ac10` `0x559e900`) holds `l1/src/exchange/impl_vault.rs:154:63`; RE-001-i3925-vaults-handler-owners. Decided on 2026-12-26 with the holder of exchange, who confirmed the calls and the line. That the record is the argument rests on that packet and its reviewer |
| vault distribution from an action `0x2bddac0` `0x54a53c0` `0x54a6000`, no window | exchange, probable | R4: the same state, used at 9, 14 and 14 offsets after `Vault::distribute` has returned; same packet. Their own first-party lines are only `qtys/impl_ntl.rs` and `dex_registry/clearinghouses.rs`, which travel and prove nothing |
| account wrappers `0x5591200` `0x558f9e0` | exchange, probable | R4: the same step on the same state as `0x2c3c800`, between a createVault handler and its closure body. Not by equal bodies: 1,072 bytes against 891, and only `0x2c3c800` holds `exchange/impl_abstraction.rs:279`. Their only first-party line is `dex_registry/clearinghouses.rs:11:29`, an inlined guard that the tag-52 ruling sets aside too |
| `0x46dba10`, `0x3694920`, admission `0x4d907c0` `0x4d909b0` `0x2bdb230` | as on main, weak, or undecided without a window | R7 |
| `0x2248b10` `0x413fd30` `0x52962f0` | vaults, probable | R2b |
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
