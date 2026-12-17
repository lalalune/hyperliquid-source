# RE-010 · `Action` payload serializers

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are
original ELF virtual addresses. The captured node was only read, never executed.

## Result

The node serializes its `Action` enum through eleven compiled copies: two compact JSON,
three indented JSON and six MessagePack. One independent Rust description of the payload
types, `src/node115-alt-trading-action-serialize`, compiles to bodies equal to 2,453 whole
`.text` functions (1,084,764 bytes) outside their relocation fields.

| Source of the body | Functions | Bytes |
| --- | ---: | ---: |
| `Serialize` of a payload type written here | 791 | 453,026 |
| generic of serde, serde_json 1.0.140 or rmp-serde 1.3.0 | 1,662 | 631,738 |

Raw equality is 990,348 of 1,084,764 bytes. Other packets already hold some of these
functions. This packet registers the 1,508 that no other packet holds, 719,312 bytes.

## What counts as a match

Payloads of the same shape compile to the same code, so equal bytes outside relocations do
not identify a function. `rebuild.py` also checks what each operand refers to:

- The bytes of every string literal at the operand must equal the compiled literal.
- Every jump table must lead to the same places in the function.
- A payload function needs keys and names of two or more characters in total, or a jump
  table, or an accepted caller that calls it at that place.
- A library generic makes no claim about a type and needs 128 or more bytes of code.

4,689 operands are checked this way. The other 21,166 are only recorded: calls, panic
locations and vtables. Some callees do not match yet, for example the address writer.

This rejects 207 functions that equal one of the bodies outside relocations. 0x518f830, for
example, equals `Cancel {a, o}` but writes other keys. Another 413 are left out
because nothing identifies them.

## What the code shows about the source

These choices were tested by compiling both ways. Only the stated one gives the target's code.

- `Action` and its payload structs are in different modules. In one module, the payload
  functions become private and LLVM changes how they take their arguments.
- Payload fields have newtypes such as `Nonce(u64)` and `Asset(u32)`. With plain integers
  and strings, the value is loaded before the key is written.
- Flags that are left out when false use a generic `is_default` from another module.
- The hexadecimal writers are outside the module of the fixed-size values, as they would
  be in `primitive-types`.
- The library crate itself writes `Action` as compact JSON. `RawVec::grow_one` is then shared
  from that crate, and the helpers for buffered content call it through the GOT.
- The program also writes a displayed value as JSON. This keeps the string writer of
  serde_json a shared function. The harness does the same for that reason only.

No optimization setting other than the build below is needed.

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
- `Rows` (the `pxs` field) only reproduces a size. Its wire form is not modelled, and no
  function of it is matched.
- `VoteGlobalAction` (114 variants), `OutcomeDeployOperation` and `OutcomeSettlement` are
  drafts: the bodies of these three types do not match yet. Many payloads and library
  functions below them do, and only those are counted.
- The fourth word of `EvmBytes` stands in for a shared buffer. The leverage type is
  non-zero here because its position needs a niche; the real constraint is unknown.
- `hex.rs` is an independent stand-in for `primitive-types`, which is not in the offline
  registry. Its own writer does not match the target.
- `SetGlobal` differs in every copy. `Liquidate`, `SystemSendAsset`, `NetChildVaultPositions`,
  `UpdateIsolatedMargin` and `EvmRawTx` differ in most. The first compact JSON copy has
  other sizes for payloads that contain a chain.
- Not modelled: `ValidatorL1Vote`, `SpotDeploy`, `Hip3Deploy`,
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
