# RE-010 · `Action` payload decoders

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are
original ELF virtual addresses. The captured node was only read, never executed.

## Result

The node reads its `Action` enum from JSON and MessagePack. The enum is tagged by `type`, so serde
buffers the input and decodes each payload from the buffer. One independent Rust description of the
payload types, `src/node115-alt-trading-action-deserialize`, compiles to bodies equal to 5,790 whole
`.text` functions (4,226,417 bytes) outside their relocation fields.

| Source of the body | Functions | Bytes |
| --- | ---: | ---: |
| `Deserialize` of a type written here | 2,030 | 762,862 |
| serde generic that refers to the name of one of these types | 583 | 2,223,312 |
| other generic of serde, serde_json 1.0.154 or rmp-serde 1.3.0 | 3,177 | 1,240,243 |

Raw equality is 3,865,413 of 4,226,417 bytes. Other packets already hold many of these functions. This packet
registers the 573 that no other packet holds, 653,153 bytes. Of these, 359 windows (197,226 B) are
`Deserialize` bodies of types written here. The others are library code with `dependency: vendored-crates`:
161 (423,991 B) name an Action type or are called by such a decoder, and 53 (31,936 B) have no
established caller and are registered neutrally under foundation.

5,790 records rest on 1,319 compiled bodies. Equal bodies at several addresses are separate target functions;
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
- A decoder of this crate needs such a name, literals of two or more characters, a jump table, or an accepted
  caller that calls it at that place. A library generic without them needs 128 or more bytes of code.

19,772 operands are checked this way. The other 79,810 are only recorded: calls, panic locations and vtables.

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

## Other findings

- Payload structs reject unknown keys. Orders, cancels and TWAPs take a short and a long form of each key (`a` or `asset`).
- Orders and triggers are read as their wire struct and then converted; prices and sizes have at most eight decimals.
- Hexadecimal values are read by a visitor that takes text or bytes of an exact or bounded length. The rules for
  hexadecimal values, aliases, unknown keys and `L1Map` come from
  [RE-002](../RE-002-node115-deps-wave-content/README.md), which holds the serde generics of plain payload structs.
- `L1Map` reads rows or an object, sorts them and rejects repeated keys. Up to 64 rows stay in a ring.

## Inference and gaps

- A match fixes the order and kind of fields as far as the code depends on them. Names of newtypes, of types without an
  expectation string, and error texts of hand-written conversions are mine.
- `OrderId`, `Window` and `ValidatorSignature` are invented names; the target has no such strings.
- These decoders do not match yet in any copy: `OrderWireSerde`, `TwapWireSerde`, `OrderBuilderInfo`, `ModifyWire`,
  `CreateVaultAction`, `SetGlobalAction`, `EvmRawTxAction`, the outcome deployment records, most `SetBole` variants,
  and some `SpotDeployAction` variants. Their shape here is therefore not confirmed. The `deserialize_struct` generic is meant;
  key readers of these types do match.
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
