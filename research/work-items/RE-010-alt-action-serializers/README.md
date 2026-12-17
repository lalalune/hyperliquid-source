# RE-010 · `Action` payload serializers

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are
original ELF virtual addresses. The captured node was only read, never executed.

## Result

The node serializes its `Action` enum through eleven compiled copies: two compact JSON,
three indented JSON and six MessagePack. One independent Rust description of the payload
types, `src/node115-alt-trading-action-serialize`, compiles to bodies equal to 2,502 whole
`.text` functions (1,094,818 bytes) outside their relocation fields.

| Source of the body | Functions | Bytes |
| --- | ---: | ---: |
| `Serialize` of a payload type written here | 818 | 457,367 |
| generic of serde, serde_json 1.0.140 or rmp-serde 1.3.0 | 1,684 | 637,451 |

Raw equality is 999,036 of 1,094,818 bytes. Other packets already hold some of these
functions. This packet registers the 1,513 that no other packet holds, 716,612 bytes (after the 2026-12-17 audit follow-ups below; 708 of them neutrally as vendored serde/rmp-serde generics). It had
also registered five copies of impl-serde's `serialize_uint` (1,650 bytes) as payload code;
they belong to that dependency (see `hex.rs` below).

### Correction of the first record

The first record listed 2,453 functions as the result of one source. They came from two: the build directory
still held objects of the previous version (`931325e41`), and `rebuild.py` searched those too. A clean build of
the recorded source and harness matched 2,093. Three changes followed:

- `rebuild.py --build` now requires a new or empty directory. Two clean builds give the same record.
- The harness writes compact JSON through the library crate and also directly. The two sources had differed in
  this, and the target has both copies. This restores 320 of the 362 matches that only the old objects had.
- Five enums had their variants in the wrong order (below). Correcting them adds 28 functions, 9,068 bytes.

The other 42 (24,917 bytes) are no longer counted. They are MessagePack bodies, mostly of payloads, that this
source compiles with another block layout. The old source still matches them, but no single source here
matches both sets. Registered windows went from 1,500 to 1,505 and registered bytes down by 2,835.

### Reconciliation of the correction counts (audit follow-up, 2026-12-17)

- The correction narrative above does not add up: 2,093 + 320 + 28 = 2,441, but the record holds 2,502 functions. The narrative does not explain 61 records, and the build logs from that time were not kept. The authoritative count is the stored record, which two clean builds reproduce (see `offline.log`).
- The statements "42 (24,917 bytes) are no longer counted" and "1,500 to 1,505" do not match the registry diff of 9375c263ec: 36 windows (23,462 B) removed and 41 (20,627 B) added. Use the registry, not that sentence, for those changes. After the audit follow-ups this packet registers 1,513 windows (716,612 B).
- serde_json version. The harness locks crates.io serde_json 1.0.140. The library crate lock and its `[patch]` use the vendored 1.0.154, which neighbouring windows attribute to the target, so the crate `cargo test` runs 1.0.154. `serde_json_154_check.py` builds the harness with 1.0.154: 2,500 of the 2,502 records come out with identical bodies and no new record appears. Two `Cancel::serialize` copies (0x3c24bf0 and 0x51a4090, 462 B each, caller basis) are no longer reached through their rmp-serde `serialize_newtype_struct` callers. The bodies therefore cannot tell the two versions apart. The target is believed to use 1.0.154 (from the vendored tree and neighbouring windows). The harness keeps 1.0.140 only because the stored record was made with it. The versions are not unified, because switching would drop those two records. Raw output is in `offline.log`.

## What counts as a match

Payloads of the same shape compile to the same code, so equal bytes outside relocations do
not identify a function. `rebuild.py` also checks what each operand refers to:

- The bytes of every string literal at the operand must equal the compiled literal.
- Every jump table must lead to the same places in the function.
- A payload function needs keys and names of two or more characters in total, or a jump
  table, or an accepted caller that calls it at that place.
- A library generic makes no claim about a type and needs 128 or more bytes of code.

4,826 operands are checked this way. The other 21,393 are only recorded: calls, panic
locations and vtables. Some callees do not match yet, for example the address writer.

This rejects 197 functions that equal one of the bodies outside relocations. 0x518f830, for
example, equals `Cancel {a, o}` but writes other keys. Another 416 are left out
because nothing identifies them.

### Attribution of library generics (audit follow-up, 2026-12-17)

The audit of 2026-12-17 found that windows on the `code` basis (a serde/rmp-serde generic of 128 B or more, accepted by its code alone) were all labelled as Action payload code under action-wire, although nothing tied them to an Action caller. `rebuild.py` now computes `action_called()`: the records reached from first-party (`node115_alt_trading`) records through PLT32 calls whose operand lands on the record and whose source symbol equals the record symbol, followed transitively. Every library-generic window now carries `dependency: vendored-crates` and its matched symbol in the label. Generics reached this way keep component action-wire (label "Serializer generic instantiated for an Action payload (symbol)"). The rest are registered neutrally under foundation (label "serde/rmp-serde generic instance, caller not established (symbol)"), so the owning component can claim them. Result of the rerun (raw output in `offline.log`): 708 windows (263,220 B) moved to the neutral label, 165 (68,239 B) keep an established Action caller, first-party `Serialize for ...` windows are unchanged. The rerun also registered 13 records (4,641 B) that RE-001 upper-twin windows had covered until fe03a5a501 retired those twins; their bodies and operand checks are the stored ones. Still open from the same audit: the one-to-one assignment of compiled bodies to target copies (2,502 records on 586 distinct bodies), and a raw log of two `--build` runs.

### Reuse of compiled bodies and the clean-build log (audit follow-up, 2026-12-17)

`search()` maps one compiled function to every target FDE whose bytes and checked operands equal it, so one body can back several windows. `reused()` now marks every record whose compiled body an earlier record (by address) already uses, and those windows carry the source kind suffix "(reused for an additional target copy of the same compiled body)". Of the 1,513 registered windows (716,612 B), 1,077 (490,685 B) are such reuses. The registered windows rest on 441 distinct compiled bodies; all 2,502 records rest on 586. Reuse is not proof that the target has that many separate instances in the source; it is equal code at several addresses.

`build()` now passes `--target x86_64-unknown-linux-gnu` and reads objects from that target directory, so the bodies no longer depend on the host default. The harness crates must be in the Cargo cache (`cargo +1.95.0 fetch --locked --manifest-path harness/Cargo.toml`). A first clean build reproduced `bodies.bin` byte for byte but recorded other symbol names for 336 records, because the choice among equal compiled functions followed object file order. `build()` now orders functions by short symbol, body and full symbol, which makes the choice independent of crate hashes. `comparison.json` was rewritten from such a build (only symbol names changed; bodies, starts, bases and totals are the same), and a second clean build into a new directory gave the same record. Both raw runs are in `offline.log`.

## What the code shows about the source

These choices were tested by compiling both ways. Only the stated one gives the target's code.

- `Action` and its payload structs are in different modules. In one module, the payload
  functions become private and LLVM changes how they take their arguments.
- Payload fields have newtypes such as `Nonce(u64)` and `Asset(u32)`. With plain integers
  and strings, the value is loaded before the key is written.
- Flags that are left out when false use a generic `is_default` from another module.
- The hexadecimal writers are outside the module of the fixed-size values, as they are in
  impl-serde (below).
- The library crate itself writes `Action` as compact JSON. `RawVec::grow_one` is then shared
  from that crate, and the helpers for buffered content call it through the GOT.
- The program also writes a displayed value as JSON. This keeps the string writer of
  serde_json a shared function. The harness does the same for that reason only.

- Variant order follows the name arrays that the target passes to its own `Deserialize` code. `MarginMode` is
  `normal`, `noCross`, `strictIsolated` (array at 0x643e188; the decoder at 0x2868990 writes 0, 1 and 2).
  `Hip3CrossMarginTradingMode`, `Side`, `TemplateRole` and `LiquidateRequest` were also reversed or swapped.
  The names on the wire did not change, only the numbers in memory.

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
- `hex.rs` stands in for impl-serde 0.4.0. Its `serialize_uint` and `serialize_raw` compile to
  that crate's bodies, and the target's copies are that crate's code. Each `serialize_uint`
  copy (0x2631490, 0x26315e0, 0x3ee77f0, 0x4e1c360 and 0x4e1c600, 330 bytes each) passes the
  Location `z_vendor/impl-serde/src/serialize.rs:170:20` (`let bytes = &bytes[non_zero..];`)
  to the slice index panic. It calls impl-serde's `to_hex_raw` at 0x2eabb50 through the GOT
  entry 0x64e4d08. These functions are compared here, but `rebuild.py` never registers them:
  RE-002 (`RE-002-i3929-idna-icu-smallvec-impl-serde-census`) holds the five `serialize_uint`
  copies and RE-008 the six `serialize_raw` copies, built from the published crate.
  Its own writer does not match the target.
- `SetGlobal` differs in every copy. `Liquidate`, `SystemSendAsset`, `NetChildVaultPositions`,
  `UpdateIsolatedMargin` and `EvmRawTx` differ in most. The first compact JSON copy has
  other sizes for payloads that contain a chain.
- Not modelled: `ValidatorL1Vote`, `SpotDeploy`, `Hip3Deploy`,
  `CSigner`, `UserOutcome`, `SpotUser`, `ActivateOutcomeDeployer`, `FinalizeEvmContract`,
  `AuthorizeAqav2Role`, `ReassessFees`.

## Build

rustc 1.95.0 on an x86_64-unknown-linux-gnu target (pinned with `--target`), `opt-level=3`, overflow checks, ThinLTO, `codegen-units=16`.

```sh
P=research/work-items/RE-010-alt-action-serializers
python3 $P/rebuild.py                      # replay bodies.bin
python3 $P/rebuild.py --build work/action  # compile in a new directory and require the same result
python3 tests/test_alt_action_serializers_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-trading-action-serialize/Cargo.toml
```

The tests reject changed code, shortened bounds, other literals and other jump tables. They also compare the
five enum orders with the target's name arrays. The harness is
not vendored: it needs the 22 crates.io packages of its lock in the Cargo cache.
[offline.log](offline.log) has the output.

## Evidence

Change types: non-ui

Proof of change: the registered functions had no window before. No acceptance gate changes.
