# RE-010 · `Action` payload serializers

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are
original ELF virtual addresses. The captured node was only read, never executed.

## Result

The node serializes its `Action` enum through eleven compiled copies: two compact JSON,
three indented JSON and six MessagePack. In the archived run, one independent Rust description of the payload
types, `src/node115-alt-trading-action-serialize`, compiles to bodies equal to 4,127 whole
`.text` functions (2,214,440 bytes) outside their relocation fields.

| Source of the body | Functions | Bytes |
| --- | ---: | ---: |
| `Serialize` of a payload type written here | 1,268 | 1,039,032 |
| generic of serde, serde_json 1.0.154 or rmp-serde 1.3.0 | 2,859 | 1,175,408 |

Raw equality is 2,004,690 of 2,214,440 bytes. Other packets already hold some of these
functions. This packet registers 1,918 windows (938,970 bytes) that no other packet holds; copies whose
callees differ are left out as the reuse callee audit decides (see below).

### Buffered order and cancellation corrections (#3912)

The [caller replay](order-wire/README.md) supersedes two attributions from #11502.
All six buffered `OrderWireSerde.a` calls store the nine-byte newtype name
`AssetWire`. The original five-byte `Asset` passed the parent comparisons but
failed inside the called field writers. The corrected model retains decimal
strings for `p` and `s`. The same replay rejects the stored `CancelAction`
name at 0x46c9950. The collection call there identifies `CancelByCloidAction`.

### Historical `OrderWireSerde` result from #11502 (2026-12-17)

The archived run used `Asset` for `a`. In that run the 24-codegen-unit
build supplies one 1,197-byte `Order` body that matches these three previously unmatched target functions:

| Address | Target SHA-256 | Raw-equal bytes |
| --- | --- | ---: |
| 0x28926d0 | `afbd7244900c80598f3fdccb30c04c9daa62973ca5dac36ca1355d859d02f72d` | 1,048 |
| 0x3be3a60 | `6945859c77b6e98c0be11ab4b2089f90fa2d8050bb8eb3820987dfed79c8e263` | 1,059 |
| 0x51789b0 | `0d96d1d5ad2a2b06632b10e9bd8f1ca2630e1c8c7b16016dd1d57080de23caa6` | 1,050 |

For each function, all 1,045 non-relocation bytes are equal and the remaining 152 bytes are 38 four-byte
relocation fields. Every checked referent agrees; none is false. The comparison covers 3,591 bytes across the three
whole FDE extents. A focused control that changed `a` to `Asset` and also changed `p` and `s` to `Text` did not match
these targets and regressed the complete record from 4,114 to 4,096 functions (3 additions, 21 removals), so that
combined wrapper hypothesis was rejected and its generated changes were restored.

The complete 13-layout record has 14 additions (15,566 B) and one withdrawal (300 B), a net gain of 13 functions
and 15,266 B. Besides the three functions above, it adds 994-byte `Order` serializers at 0x2893090, 0x3be3f10
and 0x5179660 (854, 864 and 855 raw-equal bytes), `CDepositAction2` at 0x46ab040 (678 B), `TwapCancelAction`
at 0x46ac260 (911 B), and six 1,234-byte `SerializeMap::serialize_entry` copies. Those six generics were already
registered by other packets; the eight first-party additions are new windows here.

The withdrawal is the generic `SerializeStructVariantAsMapValue::serialize_field` at 0x45a7400. Its archived body
still passes the target comparison (266/300 raw-equal bytes), but none of the current 13 layouts emits that body,
so it is withdrawn rather than retained as a current-source match. Ten retained records have unchanged source
bodies and target extents; only deterministic symbol or callee tie attribution changed. Registered windows rise
at validation base 84b6aad562 from 2,239 (1,154,757 B) to 2,246 (1,162,619 B). After rebasing onto 829953e89a, current-main ownership de-duplication had already reduced this packet to 1,919 windows (931,108 B); the eight additions and one withdrawal yield 1,918 (938,970 B). No acceptance gate changes.

### `SpotDeployAction` and the token writer (2026-12-17)

The 11 `SpotDeployAction` serializers (0x28c66b0, 0x28c8010, 0x28c9a60, 0x28cb4b0, 0x3b57270, 0x3b58cc0, 0x3b5a630,
0x53855a0, 0x5386ff0, 0x5388950, 0x538a2b0; 72,543 B, 64,928 B raw-equal) now match. Seven are registered here;
0x53855a0, 0x5386ff0, 0x5388950 and 0x538a2b0 were registered meanwhile from RE-005-i3912-spot-deploy-json and -rmp. Two things were wrong:

- `registerToken2.spec` is `Unvalidated<TokenSpec>`, not `TokenSpec`. The target writes that field through
  0x50ae220, 0x467db30 or 0x25c66b0 (442 B each), which box the `TokenSpec` content into
  `Content::NewtypeStruct("Unvalidated", ..)` (`lea rcx` to "Unvalidated", length 11, at +0x80). JSON hides the
  wrapper; only the buffered writer shows it. With the plain type LLVM built that writer into
  `SpotDeployAction::serialize`; with the wrapper it stays a call, as in the target.
- The buffered token writer `<Unvalidated<Token>>::serialize::<ContentSerializer>` (0x50ba9f0, 0x469a670, 253 B,
  [RE-005-node115-unvalidated-token-content](../RE-005-node115-unvalidated-token-content/README.md)) takes its argument
  by pointer and is not built into its callers in two of the three modules. Pre-link IR (`thin-lto-input.bc`, 2 units)
  showed why our builds differed: every direct caller of that instance was in one codegen unit, so rustc made it
  internal, LLVM promoted the argument to a value, and the callers loaded the number (`mov rsi, [r14+8]` where the
  target has `mov rsi, r14`). When the unit that holds `SpotDeployAction` calls it directly instead, ThinLTO imports
  and inlines it. The target behaves as if a third unit also called it. The harness feature `separate-unit` adds
  exactly that: `harness/src/separate.rs` writes `Direct<Unvalidated<Token>>` (a generic transparent wrapper; the MIR
  inliner resolves a plain wrapper and then calls the inner writer instead) and holds 200 filler functions, so that
  rustc never merges that module with the payloads. Built with 4 and 3 codegen units, it gives the pointer form. The
  third module of the target (0x28c66b0, 0x28c8010, 0x28c9a60, 0x28cb4b0) has the by-value form of the plain 3-unit build.

Inference, not established: in #115 the token writer has callers in more than two codegen units. Which crates or
modules those are is unknown; the filler module is a build device, not a claim about the node source.

The new record has 59 functions (103,879 B) that the one before lacked, and lacks two of its functions:
`StartFeeTrialAction::serialize` 0x36ab130 (814 B) and a `SerializeStruct::serialize_field` 0x520cef0 (290 B) come out of
none of the 13 builds, nor out of 18 scratch builds with other unit limits. Their windows are withdrawn, because the
corrected source does not reproduce them.

Copies found since the [reuse callee audit](../RE-005-node115-reuse-callee-audit/README.md) are judged here with its
comparison (`reuse_withdrawn()`), library records included. The audit judged the first record and keeps it in
`snapshot/first-serializer-record.json`. A new copy whose callees differ from those of the lowest copy is left out,
with one exception: a payload serializer identified by its own literals (variant names and keys) is registered, and its
label says "same compiled body as a lower copy, but some callees differ: another serializer". Five windows carry it,
three of them `SpotDeployAction` copies: compact and indented JSON and the two MessagePack forms call different writers
from the same code. 17 new copies (library generics and records known only through a caller) are left out.

**Rebuild check (2026-12-19, #3912).** The seven `separate-unit` copies above no longer come out of the current
source. `build_all()`, `search()` and `records()` of this `rebuild.py`, run unchanged on main `5de5e7f0fb` (13 layouts),
give the corrected record exactly (`require_corrected()` digests `efed573b…`, `7b2b153f…`; 4,169 functions,
2,210,274 B), and that record lacks 0x3b57270, 0x53855a0, 0x538a2b0 (6,729 B, body `0b34fe0c…`) and 0x3b58cc0,
0x3b5a630, 0x5386ff0, 0x5388950 (6,483 B, body `7492a15e…`). [order-wire/layouts.log](order-wire/layouts.log) already
lists all seven as `absent`. The four copies 0x28c66b0, 0x28cb4b0, 0x28c8010 and 0x28c9a60 still come out. The cause is
the `OrderWireSerde.a: Asset -> AssetWire` edit of `types.rs` in df04e8870d: the same harness with `types.rs` from
df04e8870d^ gives all seven again, with the archived body digests, in its 3-unit `separate-unit` build (its 4-unit build
gives none of the 11). With the current `types.rs` the main and `wide` binaries of the 3-unit `separate-unit` build hold
8,624 to 8,841 B `SpotDeployAction` bodies instead of the 6,483/6,729 B ones. Negative tries: a separate `AssetWire`
in `types.rs` (its 3- and 4-unit `separate-unit` and 24-unit builds give none of the seven, nor the Order field writers
0x45a5a50, 0x45a76f0, 0x4fef040, 0x4ff0e80), and `BULK` of 100 or 400 functions instead of 200 (3- and 4-unit
`separate-unit` builds unioned with the other 11 current builds: the 4,169-record result unchanged, none of the seven). The three windows registered from this packet's archived bodies (0x3b57270, 0x3b58cc0,
0x3b5a630; 19,695 B) therefore rest on the source before df04e8870d, not on the current one. Nothing is withdrawn here.
The other four copies are registered from RE-005-i3912-spot-deploy-json and -rmp, which pin their own tree.

**Fourteenth layout (2026-12-19, #3912, later the same day).** The current source gives all seven again in one more
layout: `separate-unit` and `inline-maps` together at 3 codegen units. Eight trial layouts with the current
`types.rs` (`separate-unit` at 1, 2, 5, 6 and 8 units; both features at 2, 3 and 4 units), searched one build at a
time: only the 3-unit build with both features gives any of the seven, and it gives all seven with the archived body
digests (`0b34fe0c…` 6,729 B at 0x3b57270, 0x53855a0, 0x538a2b0; `7492a15e…` 6,483 B at 0x3b58cc0, 0x3b5a630,
0x5386ff0, 0x5388950). `BUILDS` now has this layout. `build_all()`, `search()` and `records()` with the 14 layouts
give 4,176 records: the 4,169 of the corrected record unchanged (no record lost or changed) plus exactly the seven,
each equal field for field to its archived record in `comparison.json` (same `source_offset` 670,040 and 676,769);
`bodies.bin` gains nothing (`7b2b153f…` as before). `restore_separate_unit()` adds the seven archived records to the
corrected projection and requires the result digest `b2a7787c…`; `--build` now compares the build with that. On the
box the LFS object `order-wire/delta.json.gz` is not available, so the check ran on the 13-build text, whose digest is
the corrected projection's (`efed573b…`): restoring it gives the 14-build text byte for byte. Controls: restoring twice,
an archive without 0x538a2b0, and a `source_offset` changed by one in the 0x3b57270 record are rejected.
Raw output in [order-wire/rebuild-check.log](order-wire/rebuild-check.log). The three windows registered here
(0x3b57270, 0x3b58cc0, 0x3b5a630) are reproduced by the current source again; no registry change.
These results are for main `1994295e2c`. On main `a9b5a57ccc` the crate also has 3f1130ee52 (#12396, `ValidatorProfile`
written through `hex::to_hex_raw`), and the 14 layouts give 4,189 records: the seven above unchanged, but five records
of the corrected record lost (0x2631270, 0x291bde0, 0x291f850, 0x45a7400, 0x592e950) and 18 gained, so `--build`
no longer reproduces the corrected record there, with 13 layouts or 14 (log step 8). That is open; nothing is changed
for it here.
Inference, not established: the `inline-maps` merge stands in for the target's unit layout; which node crate gives
the token writer its third caller remains unknown.

**`ValidatorProfile` text and the current-source record (2026-12-23, #3912).** Observed in #115: the two
`ValidatorProfile::serialize` copies 0x57cb520..0x57cb616 and 0x57cb780..0x57cb897 (registered from
[RE-005-i3912-validator-set-rmp](../RE-005-i3912-validator-set-rmp/README.md)) make five calls each: one formatting
call through the GOT slot 0x64df6e8 with the template at 0x447160 (`c0012dc0012dc000`, three arguments joined by `-`),
the string writer (0x57cf5d0 / 0x57cf860) and two deallocation or unwind calls. Neither calls the hex writer
that `hex::serialize_raw` 0x2631270 calls through the GOT slot 0x64e4d08; the address arguments reach alternate lower hex through
format callbacks (that packet's census). 3f1130ee52 wrote both addresses with `hex::to_hex_raw` before formatting.
Its bodies make seven calls (closest 333 B and 366 B, mnemonic-sequence ratio 0.791 and 0.818 to the targets). It
also moved the bridge-deposit chain out of the rebuild (step 8 above). `types.rs` now formats the power and two
`ProfileAddress` arguments, each `0x` and two lowercase digits per byte. The output text is unchanged; the test
`validator_profile_hex_serialize` passes, with a new leading-zero case. The bodies now make five calls (closest 210 B and 243 B, ratio 0.901 and 0.916).
Neither copy matches yet: the target is 36 B longer, and copying `*self` first (ratio 0.967 and 0.972) loses
0x291bde0 and 0x592e950 again, so that form is not used. With the 14 layouts on main 56d919e15c the source gives
4,190 records (log step 9). Against the restored record of 1994295e2c it loses 0x2631270, 0x291f850 and 0x36ab460. All three are registered from
their own packets' bodies (RE-002 wave 3, RE-011 bridge event id, RE-005 tagged arm). It gains 17, all already registered elsewhere or
here. It recovers 0x291bde0 and 0x592e950 (`L1ValidatorVoteBridgeDepositAction`, 949 B each) and 0x45a7400,
which main without the change loses. Of the 2,584 registered windows whose source or prior candidate is this packet's `bodies.bin`, the
current source leaves 17 (8,536 B) unreproduced. The restored record leaves 18 (10,022 B), and main without the change leaves 18 (9,495 B).
`--build` now requires the pinned digests of this result (`CURRENT`) and exactly these
losses and gains (`SOURCE_CHANGES`). Controls in step 9: the build without the change, the `*self` variant, a dropped record, a
changed `source_offset` and a changed body byte are rejected. No registry change. Open: the 17 unreproduced windows (among them
`CDepositAction2` 0x46ab040, `TwapCancelAction` 0x46ac260 and `AgentSendAsset` 0x46ca720). The restored record does not give them
either; they rest on the archived bodies only.

### Correction of the first record

The first record listed 2,453 functions as the result of one source. They came from two: the build directory
still held objects of the previous version (`931325e41`), and `rebuild.py` searched those too. Commit `9375c263e`
found this, corrected five enum orders and made `--build` require a new or empty directory. The numbers above come
from clean builds of one source under eleven build configurations (below), and a second set of clean builds gives
the same record.

### Reconciliation of the correction counts (audit follow-up, 2026-12-17)

The counts given with commit `9375c263e` (2,093 clean matches, 42 no longer counted) did not add up to its record
of 2,502 functions, and the build logs of that time were not kept. They are superseded: the present record comes from
logged builds. For older changes use the registry history, not that commit's text.

serde_json version: earlier records were made with crates.io 1.0.140, while the target is believed to use the vendored
1.0.154. The harness now uses 1.0.154 from the vendored tree, like the crate itself. Before the switch, a build with
each version gave 4,035 common records, all with identical bodies, so the bodies do not tell the versions apart. The
script for that check is no longer needed and was removed.

## What counts as a match

Payloads of the same shape compile to the same code, so equal bytes outside relocations do
not identify a function. `rebuild.py` also checks what each operand refers to:

- The bytes of every string literal at the operand must equal the compiled literal.
- Every jump table must lead to the same places in the function.
- A payload function needs keys and names of two or more characters in total, or a jump
  table, or an accepted caller that calls it at that place.
- A library generic makes no claim about a type and needs 128 or more bytes of code.

14,669 operands are checked this way. The other 41,660 are only recorded: calls, panic
locations and vtables. Some callees do not match yet, for example the address writer.

This rejects 323 functions that equal one of the bodies outside relocations. 0x518f830, for
example, equals `Cancel {a, o}` but writes other keys. Another 515 are left out
because nothing identifies them.

Call operands are judged afterwards by [RE-010-i3912-serializer-callee-identity](../RE-010-i3912-serializer-callee-identity/README.md)
(#3912). Where #115 calls a function that the builds identify as another one, and no build gives a function with the right
callee, `register()` leaves the record out (`callee_identity()`, 52 library generics). Payload serializers named by their
own literals stay with a label (7). The record's callee names for 0x50ac7d0, 0x50b0260 and 0x467afe0 are corrected there.

### Attribution of library generics (audit follow-up, 2026-12-17)

The audit of 2026-12-17 found that windows on the `code` basis (a serde/rmp-serde generic of 128 B or more, accepted by its code alone) were all labelled as Action payload code under action-wire, although nothing tied them to an Action caller. `rebuild.py` now computes `action_called()`: the records reached from first-party (`node115_alt_trading`) records through PLT32 calls whose operand lands on the record and whose source symbol equals the record symbol, followed transitively. Every library-generic window now carries `dependency: vendored-crates` and its matched symbol in the label. Generics reached this way keep component action-wire (label "Serializer generic instantiated for an Action payload (symbol)"). The rest are registered neutrally under foundation (label "serde/rmp-serde generic instance, caller not established (symbol)"), so the owning component can claim them. With the present record, 889 registered windows (372,186 B) are neutral, 833 (374,752 B) have an established Action caller and 997 (830,069 B) are first-party `Serialize` bodies.

Still open from the same audit: there is no one-to-one assignment of compiled bodies to target copies. The 4,057 records use 1,078 distinct bodies; twins of one body are separate target functions with equal code outside relocations. The raw log of two `--build` runs that the audit asked for is in `offline.log`.

### Reuse of compiled bodies and the clean-build log (audit follow-up, 2026-12-17)

`search()` maps one compiled function to every target FDE whose bytes and checked operands equal it, so one body can back several windows. `reused()` now marks every record whose compiled body an earlier record (by address) already uses, and those windows carry the source kind suffix "(reused for an additional target copy of the same compiled body)". Of the 2,719 registered windows (1,577,007 B), 1,869 (1,040,518 B) are such reuses. The registered windows rest on 862 distinct compiled bodies; all 4,057 records rest on 1,078. Reuse is not proof that the target has that many separate instances in the source; it is equal code at several addresses.

`build()` passes `--target x86_64-unknown-linux-gnu` and orders functions by short symbol, body and full symbol, so the choice among equal compiled functions does not follow object file order. Every harness dependency is a vendored tree of this repository; `Cargo.lock` has no registry source, and the recorded builds ran with an empty `CARGO_HOME`.

The path of the checkout also mattered. Cargo hashes the absolute path of path dependencies into crate names, and rustc's merging of codegen units depends on those names. With the same source, a build from another directory lacked 18 of 4,056 records and had 19 others. `build_all()` therefore builds through one fixed symlink, `/tmp/node115-re010-action-serializers`. With it, two checkouts at different paths give the same record. So about 1% of the record depends on arbitrary unit order: those bodies are what this source compiles to in one layout, not in every layout.

## What the code shows about the source

These choices were tested by compiling both ways. Only the stated one gives the target's code.

- `Action` and its payload structs are in different modules, and most actions have a module of their own. rustc
  builds its codegen units from modules. In one module, the payload functions become private and LLVM changes how
  they take their arguments.
- Payload fields have newtypes such as `Nonce(u64)` and `Asset(u32)`. With plain integers
  and strings, the value is loaded before the key is written.
- Orders, triggers and TWAPs are taken apart by a pattern when they are converted for writing. Reading the fields
  one by one loads them after the call that formats the price; the target loads them before. They can be cloned
  but not copied. The function that formats the price is generic: as a plain function of this crate, none of these
  serializers matches.
- Four numbers (`GasAuctionParams.m`, `Window.n`, `ntli` of isolated margin, and similar) are loaded only after their
  key is written. Their type has its own serializer and adds no wrapper name: `Plain` here.
- Some callers have the map serializer built in and others call it. The feature `inline-maps` selects the form.
- EVM bytes are hexadecimal text in JSON and raw bytes in MessagePack, as alloy writes them with const-hex.
- Flags that are left out when false use a generic `is_default` from another module.
- The hexadecimal writers are outside the module of the fixed-size values, as they are in
  impl-serde (below).
- The library crate itself writes `Action` as compact JSON. `RawVec::grow_one` is then shared
  from that crate, and the helpers for buffered content call it through the GOT.
- Integers are written by itoa 1.0.11, as [RE-002](../RE-002-node115-itoa-link/README.md) found.
  Its writers stay separate functions because JSON also has integer map keys and more than
  one output type. The harness uses both.
- The map iterator is a plain wrapper around a choice of two iterators. Its `next` is not
  marked `#[inline]`, and only `next` and `size_hint` are written out.
- In an enum serializer, arms with one payload type share one call. This separates types that
  are written alike, such as the two kinds of `u64` in `VoteGlobalAction`.
- Wrappers such as `Unvalidated`, `PerpCoin` and `Token` hold their string or number directly. JSON
  hides such a wrapper, but the buffers for enum payloads keep its name, so one extra level changes the code.
- Variant order follows the name arrays that the target passes to its own `Deserialize` code. The test compares
  47 enums with those arrays. Two have no array with the same names: `Abstraction` and
  `Hip3SubDeployerActionVariant`.
- The program also writes a displayed value as JSON. This keeps the string writer of
  serde_json a shared function. The harness does the same for that reason only.

rustc merges codegen units down to a limit, which decides what LLVM inlines and shares. The
node has these serializers in several crates, merged differently. No limit gives all of them,
so the harness is compiled with six limits, with five for `inline-maps`, with two for `separate-unit` and with one for both. Each match comes whole from one build.

The target's field writers take the key as an argument because other types of the node use them too. With the
payloads alone, LLVM builds the key into every writer that has one user. The harness binary `shared` therefore also
writes fields of the same types under other keys. The binaries `compact`, `pretty`, `named` and `owned` have one
output format each, as some of the target's crates do.

The function that grows a vector keeps its layout arguments only where a crate also has vectors of
items wider than a byte. The target has both forms. The harness therefore has one binary with byte
vectors only and two with wider ones.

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
- Every `Action` variant has a payload type now. The `Action` enum itself matches in seven functions,
  `VoteGlobalAction` (114 variants) and `CSignerAction` in eight, `Hip3DeployAction`, `UserOutcomeAction` and
  `SpotUserAction` in eleven, `OutcomeDeployOperation` and `ValidatorL1VoteAction` in five.
- `SpotDeployAction` matches in all 11 copies since 2026-12-17 (see the section of that date); since df04e8870d the
  13 layouts gave only four of them; the 14th layout (both features, 3 units) gives the other seven again
  (2026-12-19 notes in that section).
- The fourth word of `EvmBytes` stands in for a shared buffer. The leverage type is
  non-zero here because its position needs a niche; the real constraint is unknown.
- `hex.rs` stands in for impl-serde 0.4.0. Its `serialize_uint` and `serialize_raw` compile to
  that crate's bodies, and the target's copies are that crate's code. Each `serialize_uint`
  copy (330 bytes each, for example 0x2631490 and 0x4e1c600) passes the
  Location `z_vendor/impl-serde/src/serialize.rs:170:20` (`let bytes = &bytes[non_zero..];`)
  to the slice index panic. It calls impl-serde's `to_hex_raw` at 0x2eabb50 through the GOT
  entry 0x64e4d08. These functions are compared here, but `rebuild.py` never registers them:
  RE-002 packets hold the eight `serialize_uint` copies and one `serialize_raw` copy, RE-008 packets the other six
  `serialize_raw` copies, built from the published crate.
  Its own writer does not match the target.
- `LiquidateAction` matches in two functions, `EvmRawTxAction` in three, `NetChildVaultPositionsAction` in
  four. The first compact JSON copy has other sizes for payloads that contain a
  chain.

## Build

The [13-layout replay](order-wire/README.md#complete-13-layout-check)
binds the corrected run separately from the historical 4,127 rows.
It keeps all additions, absences and changes outside the registry.
The archived and corrected symbol at 0x25e58e0 is a further false
positive. The dispatch name and collection strides identify CancelAction.

rustc 1.95.0 on an x86_64-unknown-linux-gnu target (pinned with `--target`), `opt-level=3`, overflow checks, ThinLTO, at most 24, 15, 12, 6, 3 and 2 codegen units, and 16, 7, 5, 4 and 2
with `inline-maps`, 4 and 3 with `separate-unit`, and 3 with both.

```sh
P=research/work-items/RE-010-alt-action-serializers
python3 $P/rebuild.py                      # replay bodies.bin
python3 $P/rebuild.py --build work/action  # compile and require the exact corrected result
python3 tests/test_alt_action_serializers_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-trading-action-serialize/Cargo.toml
```

`bodies.bin` only grows: twin windows of other packets refer to its bodies by offset. Bodies that no record uses
any more stay in it.

The tests reject changed code, shortened bounds, other literals and other jump tables, and compare the enum
orders with the target.
[offline.log](offline.log) has the output.

## Evidence

Change types: non-ui

Proof of change: the registered functions had no window before. No acceptance gate changes.
