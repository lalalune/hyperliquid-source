# Rules: who owns a function of node #115

Use them in this order; the first rule that applies decides. Per function the answer is in [effects.tsv](effects.tsv), in [answers.tsv](answers.tsv) for the 1,024 functions that another session asked about, and in
[answers-round-3.tsv](answers-round-3.tsv) for the 1,096 of round three.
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
- **T3** All types that hold it have one owner. The owner of a holder comes from T1 to T4 again, not straight from the table. A generic wrapper is not a holder: the type that holds the wrapper is. Carriers do not count as holders: `Action`, `DelayedAction`, `DelayedActionId`, `DelayedActionBroadcaster`, `MultiSigPayload`, `Exchange`, `ExchangeMisc`, `Locus`, `AbciStateDe`.
- **T4** Only if T1 to T3 are silent, `type-owners.tsv`: basis `reviewed`, `file`, `path`, `payload` is strong, any other basis probable.

**T2 against T3 is not ranked.** If they name two owners and nothing else speaks, the type is `undecided`, main stays, and its rows are open. So far that was applied to `OrderTypeWire` only. `GrowthMode` has the same contradiction and keeps T2 from before;
`SpotMeta` has it too and keeps assets, because its own source file is in #115. One ranking has to hold for all three.

**The carrier list is not settled for `Locus` and `Exchange`.** Both store values, so leaving them out can turn a silent T3 into an answer. `Hip3CrossMarginTradingMode` depends on it and is `undecided`. `UserAbstraction`, `TwapTracker` and `LiquidationCounters` need the same decision.

T2 or T3 alone is probable. Strong needs two of T1, T2, T3. One name with two field sets is two types; `UserState`, `UserStates`, `User`, `Token` and `Signature` are decided by keys or reader only.
Decisions that differ from the table of before: [types.tsv](types.tsv).

## Single decisions

| functions | owner | rule |
|---|---|---|
| `0x2bef4a0` `0x54cb650` `0x54cb960` | vaults, strong | R4: decided in RE-007-i3920-ownership-decisions; the place says exchange and yields |
| `0x2c68bb0` `0x55f3d50` `0x55f4020` `0x2c68e80` (TokenDelegate) | staking, probable | R4: they work on the staking state; the place says exchange and yields |
| eight bodies with `bole/user_state.rs:239`: `0x2bb52a0` `0x2bb7270` `0x2bb98a0` `0x548ebd0` `0x5491190` `0x2c62820` `0x55defd0` `0x55e16d0` | l1-shared, probable | R5a, one path rule for all eight |
| `0x2bb68e0` `0x2bba100` `0x548f430` `0x5490660` | l1-shared, probable | P |
| `0x2c61630` `0x2c61b30` `0x2c62590` | undecided | leads exchange and l1-shared |
| `0x2c619b0` `0x2c622f0` `0x55debb0` `0x55ded30` | assets as on main, weak | R7 |
| createVault and the other vault handlers, `0x46dba10`, `0x3694920`, admission `0x4d907c0` `0x4d909b0` `0x2bdb230` | as on main, weak, or undecided without a window | R7 |
| `0x2248b10` `0x413fd30` `0x52962f0` | vaults, probable | R2b |
| `0x529bdc0` | l1-shared as on main, weak | R7: it writes `usdtUsdcPx` and `nativePx`, so it is not library, but the element type is not known |
| `0x4773b90` | transport, strong | R1: writes `bucket_limit_mult_threshold` |
| `0x3691520` | staking, strong | R4 |
| `0x39480a0` | action-wire, probable | R1: it loads the name table `0x6491ec8` (b, c), which `0x4686df0` passes together with the name `SetUsdcRouting`. `UsdcRouting` of `Bridge2` is another type and has its own table in this unit, `0x648a658`; it stays with bridge |
| `0x3f7acf0` `0x3f7bcc0` `0x1e208d0` `0x3fb8c80` `0x3fbb040` `0x1e215b0`, and their copy `0x1deea60` | as on main, open | equal bodies of `UsdcRouting` (bridge) and `SetUsdcRouting` (action-wire) |
| 21 bodies of 341 bytes that look like `0x2861470`, without `0x2861470` `0x44403d0` `0x4d61060` | as on main, weak | R7: they serve other enums than `VaultSpotMode` |
| ten `visit_enum` and `Deserialize` bodies of `BoleOperation` | exchange as on main, weak | R7: equal to bodies for `Chain` and `ProposalCategory` |
| `0x525b610` | foundation/rust-core, strong | R2: drop glue by the body, whatever its label says |

## How to use the table

- Work from `owner_under_rules`. Rows with scope `peer` (transport, bridge, fees, action-wire on either side) wait for the other session: do not move them. Rows with scope `other` involve
  none of the five lists; they show the same rule at work and were not read one by one.
- `undecided` with a lead: match the body first, then look for evidence of its own. If it must be registered before that, use the lead and say that the owner is a lead.
- `answers.tsv` gives the answer to a proposal: `agree`, `no` with the owner that the rules give, or `open` (main stays). `answers-round-3.tsv` says `yes` if the owner changes, `no` if main stays, `open` if nobody can say yet. An open row is no evidence for the owner on main. Where a function is in several tables they say the same.
- A row here is not a match, not a proof of operands and not progress. Reassigning matched code changes no total of the whole node.
