# RE-011: interpret the #115 fee-history per-block entries and next-block tail

- Component ID: `evm-rpc` (RE-011, issue #3922, `eth_feeHistory` result vectors)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes)
- Source commit / reference commit: base `e55746b6f7b2a9256efacd3515eb925f355e5527`;
  shared interpreter `tools/x86_115.py` unmodified (SHA-256 `9bcfa733…a0f`, printed by `verify.py`)
- Claim status: observation (interpreted target outputs on 610 stated inputs, static facts,
  control results); inference (source names from the `alloy-eips` Locations, the reason the
  helper drops the numerator's high qword); unresolved items listed under limits.
- Scope included: per-block body `0x2a20b22..0x2a20d0f` of the fee-history future
  `0x2a1fd20..0x2a21c6d`; next-block tail `0x2a21414..0x2a21574`; blob fee helper
  `0x14258d0..0x14268dc` with its wide division `0x1437400..0x143986f`; next excess blob gas
  `0x1426c40..0x1426dba`; next base fee `0x143e6d0..0x143e8fe`.
  Excluded: the chain-spec base-fee parameter lookup `0x2a212d6..0x2a21414`, the reward
  window (see [reward emulation](../RE-011-node115-fee-history-reward-emulation/README.md)),
  block iteration and range reads, vector growth, response serialization, panic runtime.

## Reproduce

```sh
python3 -B research/work-items/RE-011-node115-fee-history-block-entries/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
(cd research/work-items/RE-011-node115-fee-history-block-entries && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3 (standard library plus `tools/x86_115.py`, `elf_index.py`, `fde_extents.py`),
rustc/cargo 1.95.0, Ubuntu 24.04 x86-64. The verifier authenticates the digest, asserts the
static facts, interprets every case (18.6 million instructions, about 30 s), requires
`vectors.tsv` to be byte-identical (`--write` regenerates it) and runs the controls. Cases are
deterministic (`random.Random(0x115B)`). The node is never executed; there is no network
access. [offline.log](offline.log) and [tests.log](tests.log) hold the run.

## Evidence

Coordinates are ELF virtual addresses; FDE ends are exclusive and re-checked.

**Per-block body** (row pointer R15, stride `0x3e0`, future R13). Interpreted outputs for
266 synthetic rows:

| Vector (future offset) | Element | Source |
| --- | --- | --- |
| `+0xc8` base fee, u128 | `Option<u64>` at `+0x00`/`+0x08`; `None` gives 0 | `0x2a20b22..0x2a20b79` |
| `+0xe0` gas-used ratio, f64 | `[+0x230] as f64 / [+0x228] as f64`, no zero check | `0x2a20b80..0x2a20c0f` |
| `+0xf8` blob base fee, u128 | `Option<u64>` excess at `+0x20`/`+0x28` (dword tag compare); `call 0x14258d0` with factor 1, update fraction `0x32f0ed`; `None` gives 0 | `0x2a20c1b..0x2a20c89` |
| `+0x110` blob ratio, f64 | `[+0x18] as f64 / 786432.0` (`0x4590b0`); `+0.0` when the tag byte at `+0x10` is 0 | `0x2a20c90..0x2a20d08` |

A zero gas limit gives NaN (`0/0`, bits `0xfff8000000000000`) or +infinity (`7/0`); the
ratio serializer writes `null` for both ([ratio JSON](../RE-011-node115-fee-history-ratio-json/README.md)).
Both u64 conversions use the bias pair at `0x451210`/`0x450170` with one rounding; vectors
above 2^53 equal Rust `as f64`.

**Next-block tail** (last row RBP, R12 = RBP + `0x3e0`, base-fee parameters
`max_change_denominator` in RCX:R8 and `elasticity_multiplier` pushed as R10:R9). The tail
calls slot `0x64df860` -> `0x143e6d0` only when the base-fee tag word is 1 and keeps the
result through `cmovne` at `0x2a21449` (0 for `None`), then builds blob parameters on the
stack (`0x2a2148d..0x2a214e1`: target 3, max 6, update fraction 3338477, minimum fee 1,
6 per transaction, base cost 0) and calls slot `0x64df868` -> `0x1426c40`; a `Some` result
feeds `0x14258d0` (`0x2a2151f`). 225 cases: 202 return, 23 panic.

- `0x143e6d0` returns the base fee unchanged when either parameter is zero, when
  `gas_limit < elasticity` (u128 compare at `0x143e726`) or when `gas_used` equals the
  target; otherwise the change is `|used - target| * base / (target * denominator)` with a
  checked u128 product (`mul-overflow` at helpers.rs 130:27 / 139:23, 18 cases), the increase
  is `max(1, change)` narrowed to its low qword with a checked add (helpers.rs 125:13,
  4 cases), the decrease saturates at zero. The target is `gas_limit / elasticity` in u128.
- `0x1426c40` returns `None` unless excess blob gas, blob gas used and base fee are all
  present (`0x1426c4e..0x1426c5d`); `excess + used` is checked (eip7840.rs 138:36, 1 case);
  below the target `3 << 17` it returns `Some(0)`, otherwise `Some(next - target)`. It also
  computes the parent blob fee for the EIP-7918 comparison, which never changes the result
  here because the base cost is 0.

**Blob fee helper `0x14258d0`.** 119 direct calls (117 returns, 2 zero-denominator panics
through `0x64df6b8` at `0x14268d6`, Location `alloy-eips/src/eip4844/mod.rs:491:5`). Every
returned value equals the Taylor series `factor * e^(numerator/denominator)` computed in
512-bit integers, where any overflow returns `u128::MAX` and the final quotient saturates
(`0x1426848..0x1426886`). That equals `min(series, u128::MAX)`: a 512-bit overflow implies that
the exact series already exceeds `(u128::MAX + 1) * denominator`. Observation: the helper builds its 512-bit
numerator from the low qword alone (`0x1425c28..0x1425c38`; the high qword only joins the
zero test at `0x1425df7`). For the 31 cases with a numerator of at least 2^64 the result equals
the series of the low qword, and 14 of those differ from the full-width series. All three callers zero the high qword
(`xor %ecx,%ecx` at `0x2a20c44`, `0x2a2151a`, `0x1426cdb`). The likely reason is compiler range
propagation, which is an inference.

**Interpreter scope.** Every call runs as target code except five panic entries
(`0x64df6b8`, `0x64df520`, `0x64df848`, `0x64df870`, `0x64df878`) and three GLOB_DAT
imports (`memcpy` `0x64df508`, `memmove` `0x64df568`, `memset` `0x64df750`, served by Python
copies). `.got` RELATIVE slots are served their link-time values. The shared decoder lacks
`shld r/m64, r64, cl` (REX.W `0f a5`); `verify.py` decodes only that form locally, at the four
sites reached in `0x1437400` (`0x1437674`, `0x143781a`, `0x1437943`, `0x14380e3`), as
RE-008-node115-advance-round-emulation does. Vector capacities are pre-sized, so the growth
calls (`0x64e7008`, `0x64e6148`) are asserted unreached. Each body and tail case runs under two
fill bytes for every other header and future byte (`0x5a`, `0xc3`) with equal outcomes, so
the outputs depend only on the stated fields.

**Static facts** (`verify.py`, all asserted): five FDE extents; slots `0x64df858`,
`0x64df860`, `0x64df868` and the panic slot targets; the three import names; 14 Locations;
the three constants; 13 immediates (the update fraction at all three sites, the seven other
blob-parameter stores, stride `0x3e0` at `0x2a20b12`/`0x2a212c9`, counter start 1 at `0x1425b44`);
three direct and four indirect call sites.

## Implementation and comparison

- `src/evm-rpc/src/fee_history_block.rs` (new, MIT, independently written):
  `block_fee_entry`, `blob_base_fee`, `fake_exponential` (512-bit, saturating, u64
  numerator), `calc_next_block_base_fee`, `next_block_excess_blob_gas`, `next_block_fees`,
  `BaseFeeParams` and `TailPanic`, with the native panics returned as values.
- `src/evm-rpc/tests/fee_history_block_native.rs` (5 tests): all 266 body entries (NaN
  payloads compared as NaN), all 225 tail outcomes including the 23 panics, and all
  119 helper results equal the model. Five near-miss models are each rejected by at least one
  vector: the zero-guarded ratio of the former handler, a 393216 blob divisor, a u128-width
  series, a next excess without the base-fee requirement and a u64-truncated elasticity.
- Reward window: `block_reward_percentiles` applies the row rule of the reward-row
  constructor `0x2355610..0x23558f1` and orders the rows. It then selects with the crate's
  existing `select_weighted_rewards`. A fifth test matches all 508 interpreted cases of
  [reward emulation](../RE-011-node115-fee-history-reward-emulation/README.md) (472 returns,
  36 cumulative-gas underflow panics with their row index). `src/evm-rpc` cannot depend on
  `node115-fee-history-reward`. The `RE-011-node115-storage-selector-parse-boundary`
  hash reference builds `src/evm-rpc` under its own committed `Cargo.lock`.
- Handler: `handle_fee_history` (`src/evm-rpc/src/handlers.rs`) now pushes `block_fee_entry` for
  each stored block, including the unguarded ratio and the blob fee and blob ratio. Rewards come
  from `block_reward_percentiles`. After the loop it pushes `next_block_fees` of the range's
  last block, using `InMemoryEvmRpcBackend::base_fee_params` (default
  `BaseFeeParams::FALLBACK`; now resolved by
  [base-fee params](../RE-011-node115-fee-history-base-fee-params/README.md)). `RpcBlock` gains `blob_gas_used` and `excess_blob_gas`. Before
  this change the handler zero-guarded the ratio and returned a constant reward fixture
  (`priority_fee_wei`). It also took the next base fee from `gas_price_quote` over the newest
  non-big block in the backend and pushed no blob entries.
  `src/evm-rpc/tests/fee_history_handler.rs` (the 4 tests below; later tests in the file
  belong to other packets, such as
  [base-fee params](../RE-011-node115-fee-history-base-fee-params/README.md)) drives
  `eth_feeHistory` end to end.
  It checks body `zero-limit-used` (null ratio) and `blob-used-max`, tail `blob-over-target`
  (`0x64`, `0x60cb`), reward `rounding-29` (`[2, 3, 3]`, base fee 0), reward `ties-21`
  (base fee 7, 21 prefix-0 caps `0x14`, `[0xd, 0xd, 0xd, 0xd]`) and tail `increase-overflow`.
  `ties-21` is the handler's only reward case with a nonzero base fee. With the reward call
  given base fee 0 instead of the block's (review mutant H2), it fails with `0x14` rewards
  while the other three tests pass ([tests.log](tests.log)).
  Handler assumptions: stored blocks always carry a base fee. The single stored transaction
  price is supplied as a prefix-0 cap, so the reward equals the native one when that price is
  the effective gas price. A native panic becomes internal error -32603; the node's actual
  response to that panic is not reconstructed.

**Negative controls.** Nine interpreter configurations must each change at least one native
outcome (all do; [offline.log](offline.log)): gas ratio numerator read from `+0x228`, blob
divisor 393216.0, update fraction +1 at `0x2a20c3e`, excess tag compare against 0, blob-used
tag ignored, a four-blob tail target, `cmove` at `0x2a2144b`, the helper counter starting at 2,
and the local `0f a5` form run as a right shift.

## Results and limitations

Metrics: 610 cases; 266/266 body, 225/225 tail and 119/119 helper outcomes equal between the
interpreted #115 code and the Rust model; 0 mismatches; 9/9 code controls and 5/5 model near
misses detected; 2,732 distinct target instructions reached. The composed reward path matches
508/508 reward-window cases. All 4 handler tests reproduce their named native cases through
`eth_feeHistory`.

Limits: `tools/x86_115.py` models x86-64 and is not hardware. The local `shld` decode, the
panic and import stubs replace target code. Inputs are synthetic, and HyperEVM blocks may never
carry blob fields. The chain-spec lookup that supplies the base-fee parameters
(`0x2a212d6..0x2a21414`: constant parameters at chain-spec `+0x700`, or the per-fork list
searched in reverse by timestamp) is not interpreted. Which parameters the node uses is
therefore unresolved. `BaseFeeParams::FALLBACK` (8, 2) is only the empty-list fallback.
(Resolved by [base-fee params](../RE-011-node115-fee-history-base-fee-params/README.md): all
four chain specs use the constant kind (8, 2).) The
in-memory transaction record has no transaction type or EIP-1559 caps. Native prefix values
are not mapped to transaction variants
([reward source](../RE-011-node115-fee-history-reward-source/README.md)). Blocks missing from a
requested range are still skipped, as before; that behaviour is not established from the
target. (Resolved by [range rows](../RE-011-node115-fee-history-range-rows/README.md): a block
missing from the range fails the request with tag 9, `invalid block range`, and the handler no
longer skips it.) No byte comparison, build identity or progress gate is requested.

Next question: interpret the chain-spec base-fee parameter lookup `0x2a212d6..0x2a21414` on a
synthetic chain spec. That covers the constant kind at `+0x700..0x718` and the variable kind:
the reverse fork search through `0x2692260` and the fallback to the first entry or (8, 2).
Then set `base_fee_params` from the HyperEVM chain spec. (Done in
[base-fee params](../RE-011-node115-fee-history-base-fee-params/README.md).)
