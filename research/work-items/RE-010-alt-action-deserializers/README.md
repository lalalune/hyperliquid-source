# RE-010 · `Action` payload decoders

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are
original ELF virtual addresses. The captured node was only read, never executed.

## Result

The node reads its `Action` enum from JSON and MessagePack. The enum is tagged by `type`, so serde
buffers the input and decodes each payload from the buffer. Votes also occur in the state without such a tag
and are then read directly. One independent Rust description of the
payload types, `src/node115-alt-trading-action-deserialize`, compiles to bodies equal to 9,568 whole
`.text` functions (9,311,113 bytes) outside their relocation fields.

| Source of the body | Functions | Bytes |
| --- | ---: | ---: |
| `Deserialize` of a type written here | 3,296 | 1,158,007 |
| serde generic that refers to the name of one of these types | 1,060 | 4,145,314 |
| other generic of serde, serde_json 1.0.154 or rmp-serde 1.3.0 | 5,212 | 4,007,792 |

Raw equality is 8,602,406 of 9,311,113 bytes. Other packets already hold many of these functions. This packet
registers the 1,030 that no other packet holds, 1,281,667 bytes. Of these, 505 windows (308,205 B) are
`Deserialize` bodies of types written here. The others are library code with `dependency: vendored-crates`:
345 (837,412 B) name an Action type or are called by such a decoder, and 180 (136,050 B) have no
established caller and are registered neutrally under foundation.

9,568 records rest on 2,044 compiled bodies. Equal bodies at several addresses are separate target functions;
windows that reuse a body say so in `source_kind`.

## What counts as a match

Decoders of types with the same shape compile to the same code. `rebuild.py` therefore compares a whole function
outside relocations and then checks what each operand refers to:

- The bytes of every literal at the operand must equal the compiled literal.
- Every jump table must lead to the same places in the function.
- serde describes what it expected with a string such as `struct variant SetBole::ResetIndex with 2 elements`.
  The code refers to a `{pointer, length}` pair in `.data.rel.ro`; the pointer comes from `.rela.dyn`. Both the
  length and the text must agree. So the Rust type name, the variant name and the number of fields must be the
  target's.
- A library generic that names no type and has no caller that does cannot say which type a decoder of this crate reads.
- Small library helpers known only by their caller are left out.
- A decoder of this crate needs such a name, literals of two or more characters, a jump table, or an accepted
  caller that calls it at that place. A library generic without them needs 128 or more bytes of code.

31,334 operands are checked this way. The other 161,944 are only recorded: calls, panic locations and vtables.

### Copies that call other functions

One compiled body may stand for several target functions only if they call the same functions (rule h,
[audit](../RE-005-node115-reuse-callee-audit/README.md)). `other_callees()` compares each copy with the lowest copy of the
same compiled function, call by call, with the audit's own comparison. It also covers library records and calls
through the GOT, which the audit's table does not. A callee must have the same address, the same body, or the same body outside
displacements. 1,996 of the 9,568 records fail (287 decoders of this crate, 103,082 B; 1,709 library generics,
2,707,507 B). They stay in `comparison.json` as matches of the code, but are not registered. Seven library windows (18,202 B) of the first record are withdrawn for this. Accepted callees that differ
only in displacements are not followed further.

### Correction of the first record

The first record (`a39a24faf9`) let a library generic without a type name identify a decoder of this crate. 25 registered
windows (4,131 B) rested on that, ten of them labelled `AddressEncoding` (0x23bc2d0 and others). Nothing tied them to
the type, so they are withdrawn. The code agrees, but the name was not established.

## Established names

The first version used invented names for nested types and one-letter `VoteGlobalAction` variants. Their callers
matched, so the operand of each call gave the target's decoder for the same payload and its real name. For example:

| Wire | Name in the target |
| --- | --- |
| `VoteGlobalAction` `A`, `B`, `C`, `D` | `QuarantineUser`, `CancelUserOrders`, `UserCanLiquidate`, `UserIsUnrewarded` |
| `F`, `I`, `R`, `S` | `DeployGasAuctionChange`, `HaltPerpTrading`, `SetReserveAccumulator`, `UnjailSigner` |
| `HH`, `TT`, `UU`, `XX` | `SetHip3BackstopLiquidatorParams`, `SetReferenceOracleConfig`, `SetOutcomeConstants`, `SetHardPolicy` |
| `qq`, `rr`, `ss`, `tt`, `uu` | `SetPerpDexTransferLimits`, `…OpenInterestSzCapPerPerp`, `…OpenInterestCap`, `…DailyPxRange`, `…MaxNUsersWithPositions` |
| `SetBole` `btp`, `rl`, `ri`, `t` | `BackstopLiquidatorTokenParams`, `RateLimit`, `ResetIndex`, `TestnetAction` |
| `fff` `c` | `SetUsdcRouting::PreferCctp` |

Only variants with more than one field or with named fields have such a string. Variants with one plain value keep
their wire letters, and what they mean is unknown.

### Wrapper names read from the target (2026-12-17)

The source named two wrappers of input text and collections after a guess (`Text`, and `UnvalidatedCollection` at every
level). Bodies of the same size differed from the target in one byte: the length of the name that they pass to
`deserialize_newtype_struct`. The literal at that operand gives the name:

| Place | Was | Target | Example |
| --- | --- | --- | --- |
| `SetUsdcEvmContract` `i` | `UnvalidatedCollection` | `UnvalidatedMap` | 0x28775e0 |
| `OutcomeDeployOperation::SetSubDeployers` | `UnvalidatedCollection` | `UnvalidatedVec` | 0x2884a70 |
| `ValidatorL1VoteAction` `D` | `Text` | `Unvalidated` | 0x28890e0 |
| `RetracementWire` `Pct`, `Px` | `Text` | `UnvalidatedString`, `Unvalidated` | 0x2885df0 |
| untagged id of a modified order | `OrderId` | `OidOrCloid` | 0x269f230 |
| `VoteGlobalVaultModification` `s` | `Side` | `VaultSpotMode` | 0x22a79f0 |

`UnvalidatedString` replaces `Text` everywhere else, and `UnvalidatedSet` is the name of wrapped sets. For fields whose
reader does not match yet, or that are read from a buffer (which drops the name), this is an inference. The record grew
by 90 functions (192,618 B). In the registry, 32 windows (70,920 B) are new, and one library window (0x17bf280) is withdrawn
because no build finds it any more.

### Wrapper levels, maps and byte buffers (2026-12-17, second step)

Names that buffered readers drop are still in other code of the target: the MessagePack readers and the
writers pass them as literals. A scan of `.text` for such literals gives `UnvalidatedKeyword`,
`UnvalidatedKeywordToHint` and `UnvalidatedKeywordToValue` (0x2907a40, 0x2907e40). The target's visitors of the keyword maps
of outcome templates (0x21d4830, 0x21d4680) unwrap two newtype levels below the field, so these maps are
`UnvalidatedKeywordToHint(UnvalidatedMap<UnvalidatedKeyword, HintKind>)` and the like. Other changes, each from the code:

- `Hip3DeployAction`: the seven per-asset settings (`SetMarginTableIds` to `SetDeployerFees`) pass `UnvalidatedMap` in the
  target's visitor (0x286e6e0), not `UnvalidatedVec` of pairs.
- `SpotDeployAction::RegisterToken` reads `Unvalidated` around `TokenSpec` (0x286fa30).
- `EvmBytes` is 32 bytes in the target: `EvmRawTxAction` and `SendToEvmWithDataAction` copy four words out of the reader's result, and
  dropping the value calls the fifth word of a vtable (0x20934c0). That is `bytes::Bytes`. The reader here is the one of
  alloy-primitives 1.7.3 over bytes 1.11.1, both vendored in this repository (MIT or Apache-2.0).

With these, the decoder of `Action` at 0x2bd6140 (9,014 B) and both `Hip3DeployAction` visitors match. The record grows by 94
functions (167,220 B). Against the registry when both steps landed, they add 48 windows (112,364 B) and withdraw 13 (10,328 B), 0x17bf280 among them. 14 windows of the previous record
(11,437 B: visitors and drop glue of outcome arguments, and four content readers) are not found by this build and are withdrawn.
Their types did not change, so this is a difference in what LLVM inlines, not a contradiction. Most other new matches
are copies that call other functions than their first copy, and rule h holds them back.

Unknown: the other six copies of the `Action` decoder (0x36baef0 and others) call the `UserOutcomeAction` and `SpotDeployAction`
struct readers that this build inlines, and 0x2bd34f0 and 0x36bf4f0 (11 KB each) differ more. Extra codegen-unit limits
(1, 2, 6, 8, 10, 12, 20, 32) find 7 more functions (3,421 B) and are not added.

### `Mode::M` reads `Unvalidated<u64>` (2026-12-18, third step)

The target's visitor of `Mode` (0x286d3a0) decodes variant `m` by calling the buffered newtype reader 0x2127070 with
the name `Unvalidated` (11 bytes at 0x5f174d) and stores the 8-byte result. The variant table of its field visitor
(0x2876f60, jump table 0x5f96e8) gives the order `e`, `n`, `t`, `m`. With `M(Unvalidated<u64>)` instead of `M(u64)`,
six visitors of `Mode` match (0x286d3a0, 0x286d8d0, 0x2878aa0, 0x2878d90, 0x534e360, 0x5355e10; 3,922 B). The record grows by
44 functions (79,304 B), most of them copies already held by other packets; against the registry it adds those six windows
and withdraws none. [RE-001](../RE-001-node115-vote-mode-visitors/) reached the same type independently and holds the
other copies (0x4683480, 0x4683770, 0x468d7c0); its exact-copy entries for these six extents are replaced by these windows. `register()` now applies the five owners reviewed in
[RE-001](../RE-001-node115-chain-decoder-owners/README.md) (`REVIEWED_OWNERS`), which were hand edits of the shard before.
Five more copies (`0x2674e40`, `0x467fc30`, `0x467fec0`, `0x57c23c0`, `0x57c2930`) read the names of Chain and follow
[RE-015](../RE-015-node115-chain-awsname-decoders/README.md) to constants.
Nine more (`0x23c1930`, `0x241c5b0`, `0x269baf0`, `0x3bd70a0`, `0x3c31740`, `0x3d43700`, `0x3d43ae0`, `0x4d69e90`, `0x57c2e00`) read the names of
ProposalCategory or BoleOperation and follow [RE-001](../RE-001-node115-unit-enum-type-ties/README.md) to staking and exchange.

### Drop of `Box<Action>` (2026-12-19, fourth step)

In the target, the drop of `Box<Action>` (0x21dae40, 1,582 B, 22 call sites) inlines the drop of `Action`. For variant 13,
`NetChildVaultPositions`, it also inlines both `BTreeSet` drops as `IntoIter` loops that call `dying_next` (0x2447f90,
0x24415c0). The earlier build called out-of-line `BTreeMap::drop` instances instead and was 1,322 B. The harness now has two
never-inlined functions that collect a `BTreeSet<Address>` and a `BTreeSet<Asset>` (`ca` and `cs` in `harness/src/main.rs`).
They are a build device that gives the `IntoIter` drop a second user, not a claim about the node. With them the drop of
`Box<Action>` and the drop of `Action` (0x57a9cd0, 1,701 B) match. The record gains 46 functions and loses 5 (9,482 to 9,523).
Against the registry it adds those two windows (3,283 B) and withdraws three drop-glue windows (306 B): 0x21d8d70 (48 B) is no
longer equal, and 0x3b627f0 and 0x3b62920 (129 B each) are now copies with other callees of newly recorded bodies, which
`register()` leaves to the copy job. The other four lost records (0x207bec0, 0x3967b70, 0x39690c0, 0x39ed2e0) stay
registered by [RE-002-node115-deps-wave-content](../RE-002-node115-deps-wave-content/).

### `QuorumStatus<VoteGlobalAction>` read directly (2026-12-23, fifth step)

In the state, a vote quorum status holding a `VoteGlobalAction` is read without a buffer. The #115 enum readers of
`QuorumStatus` (0x17b9fd0, 0x478ede0, 0x2f367f0; held by other packets) call a 351 B `visit_enum` (0x288a160,
0x535af40, 0x3669b70) that reads the variant and, for `Q`, calls the MessagePack enum reader of `VoteGlobalAction`
(0x478ea40 and its copies) with the name `VoteGlobalAction` (16 B at 0x454da0) and 114 variants. The `direct` bin now
declares `enum QuorumStatus<V> { Q(V), N }` (the variant letters of
[RE-008-node115-vendored-p02-decoders](../RE-008-node115-vendored-p02-decoders/harness/l/src/lib.rs)) and keeps its
decoders for `V = VoteGlobalAction`. The record gains 45 functions and loses none (9,523 to 9,568); 34 of them are
already registered by other packets. Against the registry it adds three windows (1,633 B): 0x288a160 and 0x535af40 (351 B
each) and `QuorumStatus::deserialize` 0x289be20 (931 B). Eight call other bodies than their first copy and are left to
the copy job: 0x3669b70 and 0x3678140 (they call 0x2f36630, the `VoteGlobalAction` enum reader of another packet) and
six drop-glue copies of outcome arguments. The enum is a state
type; its windows are registered neutrally (`foundation`, `vendored-crates`).

## Other findings

- Payload structs of `Action` reject unknown keys, as do `SetBole`, `SetGossipPriority`, `SetUsdcEvmContract`,
  `CSignerAction`, `SpotUserAction` and eight other nested types. Argument records of outcome operations and the wire
  structs of orders, triggers and TWAPs ignore them. Orders, cancels and TWAPs take a short and a long form of each key (`a` or `asset`).
- Orders and triggers are read as their wire struct and then converted; prices and sizes have at most eight decimals.
- Hexadecimal values are read by a visitor that takes text or bytes of an exact or bounded length. The rules for
  hexadecimal values, aliases, unknown keys and `L1Map` come from
  [RE-002](../RE-002-node115-deps-wave-content/README.md), which holds the serde generics of plain payload structs. The
  non-zero ids and leverages, the side names and the aliases of `EthEventId` come from
  [its continuation](../RE-002-node115-deps-wave-operations/README.md).
- Direct MessagePack readers match only with rmp 0.8.14, and when a library below the program uses them first, as
  [RE-002](../RE-002-node115-elf-rmp-struct-readers/README.md) found.
- rmp-serde compares the name of every newtype with `_ExtStruct`. A newtype whose name also has ten characters compiles to
  other code, so the token number, whose name is unknown here, has a name of another length.
- `L1Map` reads rows or an object, sorts them and rejects repeated keys. Up to 64 rows stay in a ring.

## Inference and gaps

- A match fixes the order and kind of fields as far as the code depends on them. Names of newtypes, of types without an
  expectation string, and error texts of hand-written conversions are mine.
- `ValidatorSignature` is an invented name; the target has no such string.
- The struct readers of 42 types match in no copy yet, so their shape here is not confirmed (key readers of most match):
  `BoleAction`, `CreateVaultAction`, `DeployerSendToEvmForFrozenUserAction`, `EvmRawTxAction`, `ForceIncreaseEpochAction`,
  `ModifyAction`, `NetChildVaultPositionsAction`, `OrderAction`, `ReserveRequestWeightAction`, `SendToEvmWithDataAction`,
  `SetGlobalAction`, `SystemBoleAction`, `SystemSendAssetAction`, `SystemSpotSendAction`, `TwapOrderAction`,
  `ValidatorL1UpdateReferenceOracleAction`, `VoteEthFinalizedWithdrawalAction`; `CValidatorProfile`,
  `GasAuctionChangeParams`, `Hip3DeployerFee`, `ModifyWire`, `NewPriorityRateDelayParams`, `OrderBuilderInfo`,
  `OrderWireSerde`, `RegisterAssetRequest`, `RegisterAssetRequest2`, `TwapWireSerde`; and the variants
  `CSignerAction::VoteJail`, `CValidatorAction::{ChangeProfile, Register}`, `Hip3DeployAction::SetPerpAnnotation`,
  `Hip3StarProxyOperation::CancelAll`, `SetBole::RateLimit`, `SpotDeployAction::{RegisterHyperliquidity, RegisterSpot,
  RegisterToken2, UserGenesis}`, `ValidatorL1VoteAction::ModifyAqav2`, `VoteGlobalAction::{ModifyCStakingPeriods,
  SetEvmBlockDuration, SetPerpDexDailyPxRange, SetReferenceOracleConfig}`.
- rustc merges codegen units down to a limit, which decides what LLVM inlines. The node holds these decoders in several
  crates, merged differently. The harness is compiled with five limits, and each match comes whole from one build.
- Cargo hashes the absolute path of path dependencies into crate names, which affects the merging. Every checkout
  therefore builds through the symlink `/tmp/node115-re010-action-deserializers`.

## Source edits of 2026-12-19

Four later edits to `src/node115-alt-trading-action-deserialize` (70aab5258d HexBytes odd-length hex, 9f2f97903f
`scaled` overflow and sign checks, fa3460fab7 `cautious` zero-size guard, 7eaa0026c8 `ValidatorProfile` trailing
segments) were merged without rerunning this packet. [source-edits-2026-12-22.log](source-edits-2026-12-22.log)
records what they do to the build. With only the last two reverted, the rebuild differs from the stored result:
9,487 records instead of 9,523, and 8 registered windows (2,302 B) no longer match (one 48 B window would be
gained). With all four reverted, the rebuild reproduces comparison.json and bodies.bin byte for byte. The
decoder crate therefore keeps the earlier readers; its tests now pin that behaviour. Which of the 8 windows each
edit breaks was not separated.

## Source edit of 2026-12-25

`SetGlobalOracleKindMap` holds `[Option<DecimalString>; 2]`, no longer a tuple: the node's buffered readers say "an array
of length 2" ([oracle-array](../RE-005-oracle-array-21d57a0/)) and its clones match only for the array
([set-global-px-array](../RE-010-i3912-set-global-px-array/)). The five builds give the same functions and the same bodies
with either type. Ten records differ, in the name of one 89 B drop only.

Independently of this edit, the current crate no longer reproduces the stored result: it gives 9,618 functions, the stored
9,568 and 50 more, all 50 registered by other packets. `rebuild.py --build` therefore stops. The stored result is kept,
since a new comparison.json would exceed the repository's 8 MB limit for committed files.
[source-edits-2026-12-25.log](source-edits-2026-12-25.log) lists both. Other packets that compile this crate were not all
rebuilt; [direct-action-decoders](../RE-010-i3912-direct-action-decoders/) was, with 81 of 81 records equal.

## Build

rustc 1.95.0 for x86_64-unknown-linux-gnu, `opt-level=3`, overflow checks, ThinLTO, at most 24, 16, 5, 4 and 3 codegen
units. All dependencies are vendored trees of this repository; `Cargo.lock` has no registry source.

```sh
P=research/work-items/RE-010-alt-action-deserializers
python3 $P/rebuild.py                        # replay bodies.bin
python3 $P/rebuild.py --build work/decoders  # compile in a new directory and require the same result
python3 tests/test_alt_action_deserializers_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-trading-action-deserialize/Cargo.toml
```

The tests reject changed code, shortened bounds, other literals, jump tables and type names, and records without
their caller. They compare 19 enum orders with the target. [offline.log](offline.log) has the output.

## Evidence

Change types: non-ui

Proof of change: the registered functions had no window before. No acceptance gate changes.

**Ownership correction (#3906):** the windows compiled from `L1Map<K, V>`'s own serde code are now registered under
`foundation`, because `L1Map` is a `base` type. Counts above that call them action-wire predate this. The byte
comparisons did not change.
