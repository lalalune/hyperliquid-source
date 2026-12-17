# RE-005: Is node #115 `Action::serialize` (0x36b1600) a reproducible serde tagged-enum dispatcher, and what do its 92 arms reach?

- Component ID: `action-wire` (issue #3912, task RE-005). Two supporting
  windows, serde's `TaggedSerializer::serialize_unit_struct` and
  `SerializeMap::serialize_entry::<str, str>`, are attributed to
  `foundation` / `vendored-crates`.
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: written against `origin/main`
  `4da700dd6a40da3f22a689e80e232894c0550eb8`. The comparison source is
  `action_serialize.rs` (MIT). `gen_source.py` renders it from `arms.tsv`,
  the arm table read from the target. Dependencies are the public crates
  pinned by
  `research/work-items/RE-005-node115-wave20-rmp-serde-a-census/harness/Cargo.lock`.
- Claim status: **observation** for the byte comparisons, arm table,
  relocation bindings, call sites, the rebuilds' codegen-unit placements and
  build profiles, and noop vectors. **Inference** for the payload type shapes
  and for the reading of the `0x41b1ac0` and `0x46d72c0` build contexts, all
  noted below. **Unresolved** for the 86 payload serializers. `0x46d72c0` is
  not reproduced here; `RE-005-i3912-tagged-arm-reassess-fees` matches and
  registers it.
- Scope included: the complete FDEs `0x36b1600..0x36b3f7d` (10,621 B),
  `0x36ab7f0..0x36ab90c` (284 B), `0x471c040..0x471c15b` (283 B, with its
  LSDA) and `0x41b1ac0..0x41b1b9b` (219 B), plus the 92-entry jump table at
  `0x799f5c`. Excluded: payload
  serializer bodies (stand-ins only), the Keccak/EIP-712 helpers already
  covered by other RE-005/RE-010 packets, and any progress gate.

## Reproduce

From the repository root, offline, on Linux x86-64 with rustup toolchain
1.95.0, cargo's registry cache holding the locked crates, and python3 with
capstone and numpy:

```sh
bash research/work-items/RE-005-node115-action-serialize-dispatch/build.sh work/re005-action-serialize/build
python3 research/work-items/RE-005-node115-action-serialize-dispatch/verify.py --build-dir work/re005-action-serialize/build
python3 research/work-items/RE-005-node115-action-serialize-dispatch/verify.py   # committed packet only, about 4 s
python3 research/work-items/RE-005-node115-action-serialize-dispatch/crosscheck.py   # tables on main, about 5 s
bash research/work-items/RE-005-node115-action-serialize-dispatch/cgu_sweep.sh work/re005-action-serialize/build   # diagnostic, about 15 min
```

`build.sh` checks that `render(arms.tsv)` equals `action_serialize.rs`. It
builds the Wave-20 harness with `--release --offline --locked`, compiles the
source twice and runs each comparison binary. That binary asserts five
MessagePack encodings. The flags are `rustc +1.95.0 --edition=2021
-Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16
-Csave-temps --target x86_64-unknown-linux-gnu`. It then builds the
entry-context source (`action_serialize.rs` followed by `entry_context.rs`)
twice with `-Ccodegen-units=5` and `--extern rmp` into `ctx-1` and `ctx-2`;
only `0x41b1ac0` is taken from those builds.
`verify.py --generate --build-dir DIR` rewrites `records.json`,
`rebuilt.bin`, `vectors.tsv` and `windows.json`; regeneration is
byte-for-byte stable.
Nothing executes the node or visor. The verifier only reads the pinned ELF;
the only program run is the compiled comparison binary. `offline.log` holds
the build and verification output, with the clone path removed.

## Evidence

Coordinates are virtual addresses. `.text` file offset = VA - 0x1000.
`.rodata` file offset = VA. All four bodies are complete `.eh_frame` FDEs.
None was in `research/byte-windows.json` when this packet was first
written. Since then `RE-005-i3912-tagged-arm-l1stream` registered
`0x36ab7f0` and the RE-001 FDE-twin census registered `0x36b1600`, each
with the same extent and digest; this packet registers the other two.

Selector at `0x36b1605`: `mov rax,[rsi]; sub rax,0x86; mov ecx,0x14;
cmovae rcx,rax; lea rax,[rip-0x2f176c5]` (= `0x799f5c`), then
`movsxd rcx,[rax+rcx*4]; add rcx,rax; jmp rcx`. The tag word at `+0` selects
arm `t-0x86`; any `t < 0x86` selects arm 20 (`VoteGlobal`, the niche-holding
variant). Every arm builds serde's 72-byte `TaggedSerializer` at `rsp+8` with
these fields:

- `type_ident` `"Action"` (`0x79d5a6`, 6 B);
- the Rust variant identifier;
- `tag` `"type"` (`0x45a144`, 4 B);
- the wire name;
- the delegate from `rdx`.

`verify.py` re-derives every arm from the instructions with capstone.
`arms.tsv` records the index, tag, arm VA, identifier, wire name, class,
callee and unit name. The arm classes are:

| Class | Arms | Observed shape |
| --- | ---: | --- |
| `call` | 86 | `add rsi, 8`; call `<payload>::serialize(sret, payload, &tagged)` |
| `unit-struct` | 3 | `Noop`, `ClaimRewards`, `AgentEnableDexAbstraction`. The arm passes `"NoopAction"`, `"ClaimRewardsAction"` or `"AgentEnableDexAbstractionAction"`; the shared tail `0x36b3a7b` calls `0x471c040` |
| `niche` | 1 | `VoteGlobal`: payload at `+0`, wire `"VoteGlobalAction"`, callee `0x46c3d40` |
| `string-field` | 1 | `ValidatorL1Stream`: loads `[rsi+0x10]`, `[rsi+0x18]` and calls `0x36ab7f0(sret, ptr, len, &tagged)` |
| `zst-call` | 1 | `ReassessFees`: payload at `+0`, own serializer `0x46d72c0` |

Three pairs of variants call the same address:

- `UsdSend`/`Withdraw3` -> `0x44d1010`;
- `CDeposit`/`CWithdraw` -> `0x44b0a40`;
- `UserDexAbstraction`/`UserPortfolioMargin` -> `0x44c9d30`.

`0x471c040` calls `rmp::encode::write_map_len` `0x3d4f6d0`, then
`SerializeMap::serialize_entry` `0x41b1ac0` with (tag, wire name), then
`MaybeUnknownLengthCompound::end` `0x41aba50`. It deallocates through GOT
slot `0x64df4a0` (`R_X86_64_RELATIVE` -> `0x635de30`; the rebuild references
`_rjem_sdallocx` there). It resumes through the `.plt` stub `0x63f0a50`,
whose `R_X86_64_JUMP_SLOT` names `_Unwind_Resume`. Its 20-byte LSDA at
`0x34b67c` equals the compiled `.gcc_except_table`.

`0x41b1ac0` is serde's default `SerializeMap::serialize_entry` for
rmp-serde's `MaybeUnknownLengthCompound`, with `str` key and value. Each half
goes through `serialize_element`. With a known length it calls `write_str`
`0x41c6110` on the serializer. With an unknown length it calls `0x41c6610`
on the `Vec<u8>` buffer and adds 1 to `elem_count`. The overflow panic uses
the `core::panic::Location` at `0x6481ff8`, `rmp-serde/src/encode.rs:525:17`.
Its file pointer is an `R_X86_64_RELATIVE` to
`/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/encode.rs`. The panic
call goes through GOT slot `0x64df520` -> `0x1681da0`. A rel32 scan finds 47
direct calls, `0x46d0526` (in `0x46d0470`) and 46 sites in
`0x471c0ab..0x472e1f2`; the verifier decodes each inside its FDE.

`0x36ab7f0` references `"riskFreeRate"` (`0x79d0df`). It calls
`write_map_len` `0x3d4f6d0` (named) or `write_array_len` `0x3d50270`
(compact), and `write_str` `0x41c6110` four times.

A rel32 scan finds five direct calls to `0x36b1600`. The verifier decodes
each one inside its FDE:

- `0x36aa9f6` in `0x36aa9a0`, the signing `to_vec_named` caller (RE-010 rmp-signable);
- `0x36c57d5` in `0x36c5720`;
- `0x3beec37` in `0x3beeb30`;
- `0x3d2fcd1` in `0x3d2fb50` (MultiSigPayload field, i3912);
- `0x41d4942` in `0x41d4870`.

The same scan finds no direct calls to `0x36ab7f0` or `0x471c040` outside
the dispatcher (`0x36b349f`, `0x36b3a7e`).

Cross-check: all 92 (identifier, wire name) pairs equal
`src/action-wire/src/variants.rs`. That table was anchored to a different
site: dispatcher `0x36c3180`, table `0x79b120`.

## Implementation and comparison

`action_serialize.rs` declares `#[derive(Serialize)] #[serde(tag = "type")]
enum Action` with the 92 newtype variants in arm order. Each variant carries
`#[serde(rename = "<wire>")]`. serde_derive emits the dispatcher.

- Reconstructed payloads: the three unit structs; `ValidatorL1StreamAction
  { risk_free_rate: String }` with `rename_all = "camelCase"`.
- Stand-ins: the 86 `call` payloads, a `u64` newtype each with an
  `#[inline(never)]` serializer; `VoteGlobalAction`, which only reproduces a
  first word valid on `0..=0x85`; `ReassessFeesAction {}`.

The rebuild's three stand-in pairs are separate functions; the target folds
each pair into one callee.

| FDE | Bytes | Raw equal | Non-relocation equal | Relocations |
| --- | ---: | ---: | ---: | ---: |
| `0x36b1600..0x36b3f7d` `Action::serialize` | 10,621 | 8,838 | 8,773/8,773 | 462 |
| `0x36ab7f0..0x36ab90c` `ValidatorL1StreamAction::serialize` | 284 | 262 | 256/256 | 7 |
| `0x471c040..0x471c15b` `TaggedSerializer::serialize_unit_struct` | 283 | 259 | 259/259 | 6 |
| `0x41b1ac0..0x41b1b9b` `serialize_entry::<str, str>` (entry-context build) | 219 | 199 | 195/195 | 6 |
| **Total** | **11,407** | **9,558** | **9,483/9,483** | **481** |

Both builds of each source emit identical bodies and relocations. Every
relocation is bound to the address its target bytes encode:

- 372 `.rodata` literals, 189 distinct, including 92 `"Action"` and 92
  `"type"`. The target bytes equal the compiled literal bytes; the 4/8/16/32 B
  literals sit in `.rodata.cstN` sections in the rebuild.
- 103 calls to FDE starts. Each symbol has one address. Each arm's callee in
  `arms.tsv` is the address its compiled call binds to.
- 3 GOT slots and 1 PLT stub.
- 1 panic `Location`: same line and column, same `<crate>/src/<file>` path
  once the rebuild's `-1.3.0` directory suffix is removed.
- The jump table: its 92 compiled arm offsets equal the 92 entries at
  `0x799f5c`.

Negative controls are all rejected:

- 1,260 single-byte flips outside relocations: every such byte of the three
  small FDEs and every 16th of the dispatcher;
- 481 bindings shifted by 8;
- 4 one-byte extent truncations;
- 372 mutated literals and one `Location` with its line changed;
- 91 adjacent jump-table swaps;
- one swapped arm-table row.

### The entry-context build for `0x41b1ac0`

In the 16-CGU build `serialize_entry::<str, str>` is 222 B. After the
known-length key write it reloads the compound state (`cmp [r14], r13`)
before writing the value. Node #115 goes straight to the value write (219 B).
`entry_context.rs` (MIT, no `unsafe`) adds two functions kept by a `#[used]`
static: a second caller of `serialize_entry::<str, str>` and a caller of
`rmp::encode::write_str::<Vec<u8>>`. Node #115 has 47 and several hundred
direct callers of those two. Compiled after `action_serialize.rs` with five
codegen units, both builds emit the 219 B body. The other three FDEs are
taken only from the 16-CGU builds. The 5-CGU entry context is a codegen
configuration that reproduces this one body. It is not shown to be node
#115's build context, and it does not reproduce the functions around
`0x41b1ac0` (next table).

Build profiles (observation). `records.json` `build_profiles` lists every
compiled instance, with its size and codegen unit, of ten functions in each
committed build: the four FDEs above, the rest of the noop path and
`0x46d72c0`. `verify.py --build-dir` re-derives the profiles from all four
builds. "match" means relocation-qualified against node #115.

| Function | Node #115 | 16 CGUs (`1`, `2`) | 5 CGUs (`ctx-1`, `ctx-2`) |
| --- | ---: | --- | --- |
| `0x36b1600` `Action::serialize` | 10,621 B | match | match |
| `0x36ab7f0` `ValidatorL1StreamAction::serialize` | 284 B | match | 575 B |
| `0x471c040` `serialize_unit_struct` (caller of `0x41b1ac0`) | 283 B | match | 241 B |
| `0x41b1ac0` `serialize_entry::<str, str>` | 219 B | 222 B | match |
| `0x41c6110` `write_str` on the serializer (callee) | 1,270 B | match | 1,271 B |
| `0x41c6610` `write_str` on the `Vec<u8>` buffer (callee) | 532 B | match | 536 B |
| `0x3d4f6d0` `write_map_len` | 713 B | match | 672 B |
| `0x41aba50` `MaybeUnknownLengthCompound::end` | 438 B | match | 457 B |
| `0x43bd910` `do_reserve_and_handle` | 142 B | match | match |
| `0x46d72c0` `ReassessFeesAction::serialize` | 201 B | 198 B | 198 B |

So `0x41b1ac0` comes from a build that reproduces neither its caller
`0x471c040` nor either `write_str` callee. The other three FDEs come from
builds that give 222 B for `0x41b1ac0`. The two committed builds are not
consistent with each other, and neither is shown to be node #115's
arrangement.

`verify.py --build-dir` also prints where rustc put the relevant functions.
In the 16-CGU build `serialize_entry` is in `cgu.07`, both `write_str`
instances in `cgu.03` and `do_reserve_and_handle` in `cgu.04`. In the
entry-context build `serialize_entry` and both `write_str` instances are in
`cgu.2`, with `do_reserve_and_handle` in `cgu.1`.

Node #115 does not show this grouping. An earlier version of this README
said it did, citing six registry labels. That list left out the window that
contradicts it (review correction):

- Observation, rebuilds: each codegen unit lays out all its functions,
  first-party and upstream, in mangled-name order. The 16 objects of the
  16-CGU build have 0 descending adjacent pairs out of 132; the 5 objects of
  the entry-context build have 0 out of 143 (`records.json`
  `cgu_name_order`, re-derived by `verify.py --build-dir`).
- Observation, node #115: `0x41c5410..0x41c5489` (121 B) is serde's
  default `Visitor::visit_u8`. It widens the `u8` (`movzx eax, sil`), builds
  `Unexpected::Unsigned` (tag 1 at `rsp+0x38`, value at `rsp+0x40`), formats
  it with the `invalid type: {}, expected {}` template at `0x44f07a` and
  calls `<rmp_serde::decode::Error as de::Error>::custom` `0x3046740`. It
  then stores the `Err` tag. The verifier checks this pattern and rejects it
  on both neighbouring FDEs. Registry window `node115-rmp-json-w13-41c5410`
  labels it `_ZN10serde_core2de7Visitor8visit_u8`.
- In address order, the named windows are: `0x41b1ac0` and `0x41b5dd0`
  `_ZN10serde_core3ser12SerializeMap15serialize_entry`, then
  `_ZN10serde_core3ser5impls…` up to `0x41c3b90..0x41c3dd3`, then
  `0x41c5410` `_ZN10serde_core2de7Visitor8visit_u8`, then
  `_ZN3rmp6encode3bin13write_bin_len` (`0x41c5b90`), then both
  `_ZN3rmp6encode3str9write_str` (`0x41c6110`, `0x41c6610`). `…2de…` sorts
  before `…3ser…`, so the step from `0x41c3b90` to `0x41c5410` descends.
  `verify.py` re-reads the seven labels (this packet's compiled symbol for
  `0x41b1ac0`) and finds that this is the only descending step.

Inference: a codegen-unit boundary lies between `0x41c3dd3` and
`0x41c5410`, among the 10 FDEs `0x41c3de0..0x41c540a`. None of them
carries a symbol label in the registry at `origin/main` `79f31e1d70`. So in node #115
`0x41b1ac0` is not in the codegen unit of the two `write_str` instances,
unlike in the 5-CGU entry-context build. This assumes that node #115 was
built with rustc's default legacy mangling and that the linker kept each
codegen unit's sections together, as its default script does. The 5-CGU
grouping is therefore not evidence about node #115's layout. A build that
reproduces `0x41b1ac0` the way node #115 is laid out would keep
`serialize_entry` and `write_str` in different codegen units and still drop
the reload. Every tested split of that kind (4, 6-16 and 32 units) gives
222 B, so how node #115 drops the reload remains open.

`cgu_sweep.sh` compiles the same composed source with the entry-context
flags at 1-16 and 32 codegen units and writes the same ten-function profile
to `cgu_sweep.tsv`. The sweep builds are deleted after profiling, so the
table is diagnostic; the verifier checks that the 5-unit rows equal the
committed `ctx` profile. Sizes are node #115's where a build matches:

| CGUs | `serialize_entry` (219 B) | caller `0x471c040` (283 B) | `write_str` (1,270 B, 532 B) | `serialize_entry` shares a CGU with both `write_str` |
| ---: | --- | --- | --- | --- |
| 1 | 200 B | 384 B | 789 B, 384 B | yes (one CGU) |
| 2 | 198 B | 372 B | 783 B, 384 B | yes |
| 3 | 188 B | 415 B | 1,146 B, 562 B | yes |
| 4 | 222 B | match | 1,184 B, 650 B | no |
| 5 | match | 241 B | 1,271 B, 536 B | yes |
| 6 | 222 B | 456 B | match, match | no |
| 7, 8 | 222 B | 456 B, 437 B | 1,271 B, match | no |
| 9-16, 32 | 222 B | match | match, match | no |

`serialize_entry` is reproduced only at 5 codegen units, and no tested
build reproduces it together with its caller `0x471c040` or either
`write_str` callee. At 10-16 and 32 units every other profiled function
except `0x46d72c0` matches.

Inference: the reload goes away when the optimizer treats the `write_str`
callee as not capturing the compound. In 16-CGU IR dumps
(`-print-after=function-attrs`), `write_str::<Vec<u8>>` gains
`captures(none)` on its writer only in its own module after the thin link.
`serialize_entry`'s module imports it without that attribute. Sharing the
codegen unit is necessary in this sweep but not sufficient: 1, 2 and 3
units share it and give 200, 198 and 188 B.

Exploratory builds of an earlier rendering of this source showed that
`-Ccodegen-units` 16, 32, 64 and 256 reproduce all three FDEs, while 1, 2,
4 and 8 do not; there, merged codegen units changed inlining and
internalization. That rendering had the same items but different comments
and crate name. Only the CGU-16 builds are committed evidence.

Preimage and verification vector: the noop encoding is fixmap(1), then
`"type"`, then the arm-0 wire literal: `81a474797065a46e6f6f70`. It is
emitted by the byte-identical `0x36b1600` arm 0 -> `0x471c040` path and
asserted by the rebuild. `vectors.tsv` gives 16 preimages for the synthetic
inputs of `RE-005-node115-action-signing`: nonce 42, vault absent or
`0x22`x20, expiry absent or 999. Each preimage is the noop encoding, then
`be64(nonce)`, then `00` or `01||address`, then an optional `00||be64(expiry)`.

The verifier recomputes `connection_id = keccak256(preimage)` and the
EIP-712 `Agent(string source,bytes32 connectionId)` digest. The domain is
`Exchange`/`1`/1337/zero address, with source `a` for chain selector 3 and
`b` otherwise. All 16 rows equal that packet's model-derived `noop.tsv`.
Three corruptions per row are rejected (48): nonce 43, a flipped vault flag,
and `"Noop"` in place of `"noop"`. No key material is used.

## Cross-check against the Action tag tables on main

`crosscheck.py` (about 5 s) compares the arm table, re-derived from the ELF by
`verify.derive_arms`, with every per-index `Action` table that other packets
and crates on `main` record. It checks bytes and tables only. `crosscheck.tsv`
holds one row per index and one column per source; `crosscheck.log` holds the
output. It was written against `origin/main`
`1c67038e9` (2026-12-17). Contradictions found: **none**.

- Index rule, re-derived from each function's own instructions: all 13
  recorded dispatchers subtract `0x86` and send tags below `0x86` to index
  20. The 13 are the seven serializer copies below, the method dispatcher
  `0x36c3180`, the central router `0x2bda7c0`, the direct switch `0x2bdbaa0`,
  the timed router `0x55f99b0` (table `0x927b08`), the selector `0x2bdb5b0`
  and the classifier `0x36c30f0`. The central router and the direct switch
  hold a second selector for the flag-50 gate:
  `lea ecx,[rax+0x7a]; cmp rax,0x86; movzx; mov eax,0x14; cmovae`. Its
  byte index and default are the same. Each table has 92 entries inside its
  FDE.
- Serializer copies. The unmodified RE-010 decoder
  `tools/action_tag_serialize_115.py` finds 11 FDEs with its form-A/B
  prologue:
  - the six it already decodes: `0x2bce570`, `0x36aef70`, `0x36b3f80`,
    `0x4d84400`, `0x4d86d80`, `0x4d89700`;
  - this packet's `0x36b1600`;
  - `0x2bc95f0`, `0x2bcbbf0`, `0x2bd0ef0` and `0x4d81e00`.

  In all 11, every index carries the same Rust identifier, wire name and
  unit-struct name as our table, and the payload position fits each arm
  class. The decoder's tag-word evaluation of `0x36b1600` equals its own
  reconstruction and our table on all 227 tag words: 134 niche words, 92 arms
  and the first out-of-table word. Our copy inlines `ValidatorL1Stream` as
  loads of `+16`/`+24`, like `0x36b3f80`.
- Name tables:
  - the crosswalk of the method dispatcher `0x36c3180`, whose 92 targets are
    re-derived here;
  - the five `visit_bytes` deserializer copies and the two `type`-string
    matchers (wire name to index);
  - the two serde `VARIANTS` slices at `0x644cc40` and `0x6467f98`, read from
    the ELF through their `R_X86_64_RELATIVE` pointers. They hold the 92 wire
    names in our index order. Entry 92 is the next static,
    `"variant index 0 <= i < 92"`.
- Payload positions in the routers:
  - `action-dispatch-router-115` and `router.rs` agree with each other. Their
    fourth argument is none for 0, 5, 64 and 72 (unit and zero-sized), the tag
    pointer for 20 (niche), loads of `+16`/`+24` for 22 (the `String`), and
    `+8` or deeper for the other 86;
  - the timed router hands on no `+8` pointer at exactly 0, 5, 20, 64 and 72;
  - in the selector `0x2bdb5b0`, every `fwd8` arm is one of our `call` arms;
  - `dispatch.rs` types `()` at 0, 5, 64 and 72, `V` at 20 and `[u64; 3]`
    at 22.
- Switches and admission:
  - in `RE-010-node115-dispatch-switches-aligned`, the central, direct and
    timed variant names equal our identifiers in snake case;
  - every recorded arm address equals the re-derived table target;
  - every recorded call target equals the decoded `call`, including the GOT
    slots of indices 16, 41 and 63 in the direct and timed switches;
  - the admission handler addresses (`action-dispatch-shared-admission-115`,
    `RE-010-node115-dispatch-admission`) equal the central router's callees.
- Smaller checks:
  - `variants.rs` constants (`0x86`, `0xe1`, 20);
  - the six digest-vote arm labels of tags `0xdc` and `0xdd`;
  - `MULTISIG_ARM_INDEX` 52;
  - 13 index/name pairs stated in `router.rs` and `admission.rs` docs.
- Negative controls are all rejected: 91 adjacent name swaps, 10 arm-class
  changes, and a default index of 21 at each of the 13 dispatchers.

Observation, not a contradiction: `RE-010-action-serialize-tag-dispatch-115`
lists `RegisterReferrer`/`SetReferrer` as a pair that shares a serializer in
some copy. That holds in `0x4d84400` and `0x4d86d80`. In `0x36b1600` the two
call different bodies, `0x46cd3a0` and `0x44b4eb0`; that packet defines
sharing per copy.

## Results and limitations

- 4/4 FDEs are relocation-qualified: 11,407 B, with 9,483/9,483
  non-relocation bytes equal and 481/481 relocations bound.
- Registry: this packet registers two `vendored-crates` `foundation`
  windows inline in `research/byte-windows.json`, `0x471c040` (283 B) and
  `0x41b1ac0` (219 B), 502 B in all, and pins `records.json` and
  `rebuilt.bin`. They were held back earlier because the unsharded registry
  exceeded the relay's 8 MB file limit. `byte_progress.load_coverage`
  accepts both on a scratch registry, and neither overlaps a registered
  window. The verifier requires each registry entry to equal its
  `windows.json` row and checks both pins. The other two FDEs were
  registered meanwhile by other packets and are listed under
  `already_registered`, with the same extent and target digest (checked):
  - `0x36b1600` is `node115-fde-comptwin-36b1600` (07da3260d3), registered
    as an FDE twin of `0x36b3f80` with its relocation destinations marked
    unverified. Its source body equals this packet's compiled body, which
    the verifier checks, and this packet binds all 462 of its relocations
    to node #115 addresses.
  - `0x36ab7f0` is `node115-fp-i3912-tagged-arm-validator-l1-stream-36ab7f0`.
- Raw linked identity is not claimed: relocation fields are masked and
  bound instead.
- Not reproduced here: `0x46d72c0` (201 B target, 198 B from the
  empty-struct stand-in). Node #115 stores the result tag separately on the
  Ok and Err paths, and stores it before the error payload. The rebuild
  merges the two tag stores into one. `records.json` keeps this negative
  result. It also keeps the 222 B 16-CGU `0x41b1ac0`.
- `RE-005-i3912-tagged-arm-reassess-fees` (8e9083383b) matches `0x46d72c0`
  (201 B) with a different driver at 7 codegen units, using the same
  payload type, `ReassessFeesAction {}`. Validation of that packet in this
  clone: its `build.sh` with a fresh cargo target directory, `verify.py
  --self-test --build-dir` and `controls.py` reproduce 201 B,
  relocation-qualified (185/185 non-relocation bytes, 4 relocations). The
  verifier compares that packet's registered 201 B rebuild with this
  packet's 198 B body. Both have calls at offsets 55, 91, 133 and 153, the
  same first 76 bytes and the same last 18 bytes. The 201 B body has
  exactly the same instructions plus one more `mov qword ptr [rbx], rbp`:
  the tag store is duplicated into the Ok path (`add rbp, 4; mov [rbx],
  rbp; jmp`) and the Err path (`mov [rbx], rbp` before the two payload
  stores). The verifier rejects this relation for the 198 B body against
  itself and for a 201 B body with one flipped byte. Only block layout
  separates the two bodies.
- The 198 B stand-in body does occur in node #115. Outside its four call
  fields it equals `0x2917f90..0x2918056` and `0x53cd190..0x53cd256`, and no
  other FDE. Both are index-64 (`reassessFees`) payload serializers of other
  Action serializer copies: the only callers are `0x2bcf696` in `0x2bce570`
  and `0x4d85526` in `0x4d84400`. `RE-010-action-serialize-tag-dispatch-115`
  `insns.tsv` and `RE-005-node115-l1-action-bodies` `layouts.tsv` attribute
  the same calls to index 64. Each copy calls its own three functions in
  the `write_map_len`, `write_array_len` and `write_str` positions
  (`0x25e7670`, `0x25e7940`, `0x25e8750`; `0x57ce100`, `0x57ceba0`,
  `0x57cf860`). The verifier recomputes this list
  from the committed 198 B body, and a single flipped byte matches no FDE.
  So node #115 itself holds both layouts of the same payload serializer:
  198 B in two copies and 201 B at `0x46d72c0`. The empty-struct payload is
  right, and the layout depends on the build context. The two 198 B FDEs
  are not claimed here; they belong with the per-variant serializer work.
  None of this packet's diagnostic builds gave 201 B: the entry-context
  source at 1-16 and 32 codegen units gave 80, 177 or 198 B, or no separate
  function (`cgu_sweep.tsv`).
- For noop, every function on the path to the Keccak helper is
  byte-matched by some build: `0x36aa9a0 -> 0x36b1600 -> 0x471c040 ->
  {0x3d4f6d0, 0x41b1ac0 -> 0x41c6110, 0x41aba50}`. No single tested build
  reproduces them all: `0x41b1ac0` comes only from the 5-CGU entry-context
  build, which gives 241 B for `0x471c040` and 1,271 B for `0x41c6110`.
  `0x41c6110`, `0x3d4f6d0` and `0x41aba50` are also matched by other
  packets.
- Payload side: two of the 86 `call` targets are matched by other packets.
  `MultiSig` (arm 52, `0x3c26bf0`) is in `RE-005-i3912-multisig-tagged-rmp`;
  `ScheduleCancel` (arm 18, `0x44c4360`) is in
  `RE-005-i3912-tagged-arm-serializers`. `arms.tsv` names the variant behind
  every other callee.
- Unknown: the remaining payload schemas; the `VoteGlobal` payload type beyond
  its niche range; why three serializer pairs share a body; how node #115
  compiles `0x41b1ac0` without the reload while keeping it in a different
  codegen unit from `write_str`.
- No progress gate is requested. The action-wire identity gate stays false.

Next question: `0x41b1ac0` drops the compound-state reload only when
`write_str` shares its codegen unit in every tested build. Node #115 keeps
them apart. Does ThinLTO's import of `write_str::<Vec<u8>>` into
`serialize_entry`'s module carry `captures(none)` under some other import
or inlining arrangement? Check by diffing the post-import IR of the
16-CGU and 5-CGU builds (`-Csave-temps` `.thin-lto-after-import.bc`) for
that declaration.
