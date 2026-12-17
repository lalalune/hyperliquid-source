# RE-010 · `Action` payload serializers

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are
original ELF virtual addresses. The captured node was only read, never executed.

## Result

The node serializes its `Action` enum through eleven compiled copies: two compact JSON,
three indented JSON and six MessagePack. One independent Rust description of the payload
types, `src/node115-alt-trading-action-serialize`, compiles to bodies equal to 514 whole
`.text` functions (173,892 bytes) outside their relocation fields.

| Source of the body | Functions | Bytes |
| --- | ---: | ---: |
| `Serialize` of a payload type written here | 256 | 97,237 |
| generic of serde, serde_json 1.0.140 or rmp-serde 1.3.0 | 258 | 76,655 |

Raw equality is 158,070 of 173,892 bytes. Other packets already hold some of these
functions. 332 of them, 115,649 bytes, had no window when this packet was written; only
functions without one are registered.

## What counts as a match

Payloads of the same shape compile to the same code, so equal bytes outside relocations do
not identify a function. `rebuild.py` also checks what each operand refers to:

- The bytes of every string literal at the operand must equal the compiled literal.
- Every jump table must lead to the same places in the function.
- A payload function needs keys and names of two or more characters in total, or a jump
  table, or an accepted caller that calls it at that place.
- A library generic makes no claim about a type and needs 128 or more bytes of code.

1,039 operands are checked this way. The other 3,319 are only recorded: calls, panic
locations and vtables. Many callees do not match yet, for example the address writer.

This rejects 137 functions that equal one of the bodies outside relocations. 0x53af860, for
example, equals `Cancel {a, o}` but writes other keys. Another 240 are left out
because nothing identifies them.

## Established wire details

- Orders are converted before writing: `a` asset, `b` is buy, `p` and `s` price and size as
  decimal strings with eight implied decimals, `r` reduce only, `t` type, `c` client id.
- `f` of cancels and `a` of modifies are written only when true.
- Small sorted maps are rings and large ones trees; both are written as lists of pairs.
- `ethId` is `{b, t, e, i, h}`, where `e` is one of six bridge event names.
- Bridge validator profiles are written as one string, `{}-{}-{}`.
- The chain has four values: `Local`, `Sandbox`, `Testnet`, `Mainnet`.

## Inference and gaps

- Type names of actions come from literals in the bodies. Names of nested types and the
  meaning of single-letter keys are mine.
- `OutcomeDeployOperation` and `Rows` (the `pxs` field) only reproduce a size. Their wire
  form is not modelled, and no function of theirs is matched.
- The fourth word of `EvmBytes` stands in for a shared buffer. The leverage type is
  non-zero here because its position needs a niche; the real constraint is unknown.
- `hex.rs` is an independent stand-in for `primitive-types`, which is not in the offline
  registry. Its own writer does not match the target.
- Most indented JSON and MessagePack bodies of the payloads still differ, as do `Modify`,
  `SetGlobal` and `MultiSig` in every copy.
- Not modelled: `VoteGlobal`, `ValidatorL1Vote`, `SpotDeploy`, `Hip3Deploy`, `CValidator`,
  `CSigner`, `UserOutcome`, `SpotUser`, `ActivateOutcomeDeployer`, `FinalizeEvmContract`,
  `AuthorizeAqav2Role`, `ReassessFees`.

## Build

rustc 1.95.0, `opt-level=3`, overflow checks, ThinLTO, `codegen-units=16`.

```sh
P=research/work-items/RE-010-alt-action-serializers
python3 $P/rebuild.py                      # replay bodies.bin
python3 $P/rebuild.py --build work/action  # compile again and require the same result
python3 tests/test_alt_action_serializers_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-trading-action-serialize/Cargo.toml
```

The tests reject changed code, shortened bounds, other literals and other jump tables.
[offline.log](offline.log) has the output.

## Evidence

Change types: non-ui

Proof of change: the registered functions had no window before. No acceptance gate changes.
