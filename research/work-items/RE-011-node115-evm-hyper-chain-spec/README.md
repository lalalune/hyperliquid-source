# RE-011: node #115 HyperEVM chain-spec constructor `0x4345010` (PARTIAL, no window)

**Superseded:** [RE-011-node115-evm-chain-spec-constructor](../RE-011-node115-evm-chain-spec-constructor/README.md) matches the
function and explains both differences left here.

Issue #3918, component `evm`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses,
ends exclusive.

**Question:** does independently written Rust, built with rustc 1.95.0 and ThinLTO, give the 1,123-byte
function `[0x4345010, 0x4345473)`?

**Result: partial.** The probe is 1,142 bytes (+19). 154 of the target's 159 instructions line up with the
probe's 163 when numbers are masked. The LSDA call-site table has the same rows; the first two
(`0x0+0x382`, `0x382+0x15`) are byte-for-byte equal and the rest are shifted by the extra code. No window
is registered. [offline.log](offline.log) has the commands and the full comparison.

## Observations (from node #115)

- Callers: four LazyLock init shims `0x4354530/40/50/60` (registered by RE-011-node115-evm-chain-spec-getter)
  do `mov edi, N; jmp 0x4345010` with N = 7, 10, 8, 9. The function zero-extends the u8 and adds 0x3dd,
  so it builds the specs for chain ids 996..999.
- `NamedChain` lookup through GOT 0x64df740 -> 0x141eda0 (alloy-chains); a zero result gives
  `ChainKind::Id(id)` (tag 1), otherwise `Named` (tag 0). The pair is stored at builder+0x370.
- The builder lives at rsp+0x80 (0x3b0 bytes): a default genesis with `gas_limit = 0xe4e1c0` (15,000,000)
  at +0x318 and `ChainConfig::chain_id = 1` at +0x2b8. Some default genesis fields are first built in a
  0x80-byte temp at rsp+0 and copied in.
- `memcpy` builder -> rsp+0x430, then `shanghai_activated` through GOT 0x64ea6f8 -> 0x5bcc8d0 (out
  rsp+0xcb0), then `memcpy` back. That is reth's `cancun_activated` with Shanghai out of line.
- Direct call `0x5bd51a0` (ChainHardforks::insert, registered) with rdi = builder.hardforks (+0x380),
  esi = 0x10 (EthereumHardfork::Cancun) and rdx -> the condition {tag 4, 0} = `ForkCondition::Timestamp(0)`
  (0x5bcc8d0 uses the same tag 4 for Shanghai). Its unwind edge drops the builder (direct 0x5bce630).
- `memcpy` builder -> rsp+0xcb0, then `ChainSpecBuilder::build` through GOT 0x64ea700 -> 0x5bccf90 with
  its result written straight to rsp+0x440, then strong = weak = 1 at rsp+0x430/0x438. After that comes
  `__rust_alloc(0x880, 16)` with `memcpy` 0x880 from rsp+0x430, and `handle_alloc_error(16, 0x880)` whose
  unwind edge drops the ArcInner (direct 0x4357650). Result: `Arc<ChainSpec>` in rax.

## Source model

[harness/src/main.rs](harness/src/main.rs) gives the result above:

    let chain = Chain::from_id(989 + n as u64);
    let genesis = Genesis { gas_limit: 15_000_000, ..Default::default() };
    Arc::new(ChainSpecBuilder::default().chain(chain).genesis(genesis).cancun_activated().build())

The types are a copy of the layout model from RE-002-i11388-chainspec-builder (which matched 0x5bccf90).
This copy adds the full EthereumHardfork list (Cancun = 16), `Chain::from_id`, `ChainHardforks::insert` and the
builder setters. They live in their own crate, [harness/model](harness/model).
GOT callees are stand-ins in [harness/ext](harness/ext) (only their ABI matters). Names are ours.

Build devices, recorded so that the next attempt starts from them:
- `chain()` and `genesis()` have no `#[inline]` and live in the model crate, so they are inlined only at
  ThinLTO time. This is what gives the genesis temp copies seen in node #115. With `#[inline]` the probe stores
  straight into the builder and comes out shorter (not logged).
- `cancun_activated` is written in the probe crate, so the `insert::<EthereumHardfork>` instance is local
  and called directly, as in node #115. A second caller (`prague_activated`) keeps the fork argument. With one
  caller LLVM folds it away.

## Remaining differences (from the comparison in offline.log)

1. Node #115 writes build's result straight into the ArcInner temp at rsp+0x440. The probe writes it to a
   temp and copies it (0x870-byte memcpy), which adds 16 bytes. [arc_probe.rs](arc_probe.rs) shows the same
   extra memcpy for a plain `Arc::new(b.build())` with an unwinding build under rustc 1.95.0. With
   `-Cpanic=abort` the memcpy disappears (offline.log). Inference: in node #115 the source shape or the callee's
   attributes let LLVM forward the call result. The form that does this is unknown. `Arc::from`, `.into()`,
   `let` bindings, closures and `new_uninit` were tried and did not help (not logged).
2. Node #115 zeroes rsp+0x410 (builder hardforks) before the NamedChain call, and the probe does it after. One
   `cmovne`/`sete` pair is in the other order.

## Unknowns

- How the real code names the u8 parameter (an enum discriminant or a plain offset). Only `989 + n` is
  observed.
- Whether the real code is reth's `cancun_activated` or an equivalent sequence (the bytes do not tell).

## Reproduce

    python3 -B research/work-items/RE-011-node115-evm-hyper-chain-spec/compare.py OUTDIR
    (cd research/work-items/RE-011-node115-evm-hyper-chain-spec && sha256sum -c MANIFEST.sha256)

The build needs the crates of harness/Cargo.lock in the local Cargo cache (`--frozen`; bytes 1.11.1,
once_cell 1.21.4, tikv-jemallocator 0.6.0, the same versions as RE-002-i11388-chainspec-builder). The
probe and the node are never executed.
