# RE-012-node115-window-buckets-ctor: constructor 0x420fe10, partial rebuild

Partial. No window is registered and no gate changes. Best form so far: 122 of 167 #115 instructions equal
(`gas-auction-flat-enum`, see the 2026-12-23 section).

Target: `0x420fe10..0x42100b9` (681 bytes) in node #115 (`a6e2897c...b5301`), from the transport part list
(allocated by address proximity). The rebuilt body is 695 bytes; 119 of 167 #115 instructions are equal in a
positional diff after masking only rip-relative displacements and call/jump targets (`compare.py`).

## Observations (from the #115 bytes; see offline.log)

- No direct call or jump reaches `0x420fe10`. One `R_X86_64_RELATIVE` fills GOT slot `0x64e6b58` with it, and three
  `call [rip]` sites use that slot: `0x28d1fa5`, `0x539151b`, `0x539c33b` (`xrefs.py`). A GOT call means the callers
  are in another crate. The owner table (RE-001-node115-function-owners) lists all three callers as unregistered
  `component:dex-registry` leads. The owner of `0x420fe10` itself is not established; this packet does not claim it
  for transport.
- Arguments: `rdi` result, `rsi` count, `rdx` pointer to a 12-byte chrono `NaiveDateTime` (ymdf, secs, frac),
  `rcx` window seconds, `r8b`/`r9` an `Option<u64GT`Q, and three u64 stack arguments.
- A count above 100 returns error tag `0x154`. The option defaults to the third stack argument; when it is below that
  argument, error tag `0x155` is written with qword 0 at `+0x8` and (value, first, third stack argument) at
  `+0x30/+0x38/+0x40`. The Ok tag is `0x1a2`, stored as a word at `+0`, with the `Vec` at `+0x8`. All three tags are
  stored once, at a shared exit, from `ax`.
- window_ms is 111,600,000 when the window is 0, else min(window, 172,800) * 1000. It is a `cmovne` select, and the
  divisions by it have no zero check.
- index = max(31,536,000,000 / window_ms, max(timestamp_millis, 0) / window_ms); the second argument defaults to 2 when 0.
- The allocation is `count * 80` bytes. The allocator call passes only the size, which is the jemalloc fast path, so
  tikv-jemallocator is the global allocator. There is no zero-count test, so the count is non-zero by type. All count
  elements are written uniformly (loop unrolled by two, plus an odd tail). Each holds qword 0 at `+0`, then window_ms,
  index, the second argument, the value, the first and third arguments at `+0x10..+0x38`, and byte 0 at `+0x40` and
  at `+0x45`.

## Inferences (the model in src/lib.rs)

- `count: NonZeroUsize`, the window as plain `u64` seconds, chrono 0.4.38 `and_utc().timestamp_millis()`,
  `u64::try_from(..).unwrap_or(0)`.
- The default is applied in seconds before the cap: `if w == 0 { 111_600 } else { w }.min(172_800) * 1000`. This is the
  only form tried that gives the `cmovne` select of #115, its 32-bit division bypass mask `0x3fffffff00000000` and no
  division-by-zero check. The direct form (`window-branch`) gives a branch and a phi. Multiplying first
  (`window-mul-first`) gives the select plus a zero check.
- `(0..count).map(|_| bucket.clone()).collect()` reproduces the uniform fill; `vec![bucket; n]` writes n-1 clones plus
  a move (`vec-from-elem`, 70 equal).
- An 80-byte bucket with two align-1 options at its tail (`Option<[u8; 4]GT`Q, `Option<[u8; 10]GT`Q) gives the `+0x40/+0x45`
  stores. A 72-byte form is worse (`bucket-72-bytes`, 94 equal).
- `Error`, `Below` and `Bucket` are harness stand-ins: 0x1a2 variants so that `Ok` takes tag 0x1a2, a 72-byte variant so
  that no niche is used, a `u16` variant so that the tag stays a word, and a `repr(C)` payload for the observed offsets.
  Their real names and the other variants are unknown.

## Remaining differences

- #115 sets the tag in `ax` and stores it once at the shared exit. The rebuild stores each tag in its own block, and
  for `0x155` before the payload. This costs 14 bytes. Not fixed by: check helpers returning `Result<(), ErrorGT`Q
  with `?`, a module error converted with `From`, or a struct-variant payload. An outer `Ok(build(..)?)` gives the
  `ax` tag phi but adds a payload copy (stores at `+0x18`) and changes register allocation (680 bytes, diff not kept).
- Register allocation differs through the date arithmetic (same instructions, other registers).
- `window-branch` scores more equal instructions (132) than the final form (119) only because its registers happen to
  line up. Its control flow differs from that of #115 (branch, phi, generic division bypass). The final form is kept
  because its control flow matches.
- `overflow-checks` does not change this body (`no-overflow-checks`, same 119).

## Type identification and exit-tag trials (added 2026-12-23)

Observations (offsets read from the #115 body, compared with layouts already on main):

- The 80-byte element has the field offsets of the 0x40-byte `GasAuction` that
  `src/node115-abci/src/state/state_gas_auctions.rs` documents for reader 0x3083660: `end_gas_wei` tag at `+0` (here
  qword 0, `None`), `bucket_millis` `+0x10` (window_ms), `last_bucket` `+0x18` (index), ratio `+0x20` (the argument that
  defaults to 2), `start_gas_wei` `+0x28` (the option, defaulting to the minimum), `token` `+0x30` (first stack
  argument), `min_gas` `+0x38` (third stack argument). The two byte stores at `+0x40/+0x45` fit the two
  `Option<NodeIp>` fields of `GossipPriorityGasAuction { a: GasAuction, cw, pw }` in
  `research/work-items/RE-001-node115-fam-a-type-drop-glue/harness/l/src/exch.rs` (5 bytes each, align 1).
- The arguments arrive in `GasAuction` field order (window, start option, token, ratio, minimum).
- The `0x155` payload stores (`+0x8` qword 0, `+0x30/+0x38/+0x40`) sit at the `GasAuction` offsets of `end_gas_wei`,
  `start_gas_wei`, `token` and `min_gas` shifted by 8. What that payload type is remains unknown.

Inferences (not proved): the function builds the `Vec<GossipPriorityGasAuction>` of
`GossipPriorityGasAuctionChange::EnableAndRestart { n, p: GasAuctionParams { d, s, i, m } }`
(`src/node115-alt-trading-action-deserialize/src/vote_global.rs`): `n` the count (at most 100), `d` the window
seconds, `s` the start gas, `i` the ratio, `m` the minimum gas, plus a token. The `GossipPriorityGasAuction` serializers
are registered under orderbook (RE-012-node115-transport-owner-corrections). The owner of this function is still not
established, and nothing here claims it for transport.

Exit-tag trials (variants.py, sources in `src-variants/`, results in offline.log):

- `gas-auction-question-mark`: the GasAuction model with an inlined `GasAuction::new(..) -> Result<GasAuction, Error>`
  and `?`. Same 119 as `final`. The scratch LLVM IR of this form (`--emit=llvm-ir`, not logged) stores the `0x155`
  tag before the payload: the error is a temporary copied into the return place, and SROA writes the copy in offset
  order, tag first. Other ways of building the error (`let e = ..; return Err(e)`, `ok_or(..)?`, a `check()?` helper)
  gave the same 119 in scratch builds (not logged).
- `gas-auction-flat-enum`: a stand-in where the success `Vec` is variant `0x1a2` of the error enum itself, so each
  exit is built in place. This gives the shared exit of #115 (`mov ax,0x154` before the count test, `mov ax,0x155`,
  one `mov WORD PTR [rdi],ax`): 122 equal. It then also sinks the last `0x155` payload store (`+0x40`) and the `Vec`
  length store (`+0x18`) into one store through `rdx`, which #115 does not do. The `Below` order or repr, `repr(u16)`
  on the enum and `repeat().take()` do not remove that (122, 122, 121). An inline struct variant gives 681 bytes but
  rustc moves its value field to `+0x8`, so its layout is wrong (119).
  The flat enum is a build device, not a claim that #115 has no `Result` here.

Next step if this is taken up again: find a source form in which the error is written in place (tag after payload)
but the last payload store does not merge with the `Vec` length store.

## Reproduction

From the repository root (Rust 1.95.0, offline and locked: chrono 0.4.38, tikv-jemallocator 0.6.0):

    bash research/work-items/RE-012-node115-window-buckets-ctor/build.sh SCRATCH/build
    python3 -B research/work-items/RE-012-node115-window-buckets-ctor/variants.py SCRATCH/variants
    python3 -B research/work-items/RE-012-node115-window-buckets-ctor/xrefs.py

The probe is compiled, never run. offline.log is the raw output of these three commands, with the scratch path
replaced by SCRATCH. The trials in "Remaining differences" without a variant name were scratch builds and are not
logged; treat them as notes, not evidence.
