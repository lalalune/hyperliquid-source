# RE-010 · `Action` payload decoders

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are
original ELF virtual addresses. The captured node was only read, never executed.

## Result

The node reads its `Action` enum from JSON and MessagePack. The enum is tagged by `type`, so serde
buffers the input and decodes each payload from the buffer. Votes also occur in the state without such a tag
and are then read directly. One independent Rust description of the
payload types, `src/node115-alt-trading-action-deserialize`, compiles to bodies equal to 9,344 whole
`.text` functions (8,984,426 bytes) outside their relocation fields.

| Source of the body | Functions | Bytes |
| --- | ---: | ---: |
| `Deserialize` of a type written here | 3,167 | 1,088,722 |
| serde generic that refers to the name of one of these types | 1,020 | 3,942,965 |
| other generic of serde, serde_json 1.0.154 or rmp-serde 1.3.0 | 5,157 | 3,952,739 |

Raw equality is 8,299,894 of 8,984,426 bytes. Other packets already hold many of these functions. This packet
registers the 1,018 that no other packet holds, 1,241,489 bytes. Of these, 495 windows (288,128 B) are
`Deserialize` bodies of types written here. The others are library code with `dependency: vendored-crates`:
340 (832,584 B) name an Action type or are called by such a decoder, and 183 (120,777 B) have no
established caller and are registered neutrally under foundation.

9,344 records rest on 1,968 compiled bodies. Equal bodies at several addresses are separate target functions;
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

29,767 operands are checked this way. The other 157,354 are only recorded: calls, panic locations and vtables.

### Copies that call other functions

One compiled body may stand for several target functions only if they call the same functions (rule h,
[audit](../RE-005-node115-reuse-callee-audit/README.md)). `other_callees()` compares each copy with the lowest copy of the
same compiled function, call by call, with the audit's own comparison. It also covers library records and calls
through the GOT, which the audit's table does not. A callee must have the same address, the same body, or the same body outside
displacements. 1,975 of the 9,344 records fail (275 decoders of this crate, 91,894 B; 1,700 library generics,
2,683,839 B). They stay in `comparison.json` as matches of the code, but are not registered. Seven library windows (18,202 B) of the first record are withdrawn for this. Accepted callees that differ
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
