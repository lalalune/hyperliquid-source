# RE-011: drive the #115 fee-history future to its whole FeeHistory value; compare eth_feeHistory

- Component ID: `evm-rpc` (RE-011, issue #3922, `eth_feeHistory` result value)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes)
- Source commit / reference commit: base `a52737f6d12bbde259b32123d8f9968c2ae1ad4e`. The first version of this
  packet (`f23a17c10d`) was based on `71379e213ffc9e4b5a6e4c2b3d5b4ba53cf36396`.
  The shared interpreter `tools/x86_115.py` is unmodified; `verify.py` prints its SHA-256.
- Claim status: observation for the interpreted FeeHistory values, errors and panics of 29
  stated stores, 123 static facts and 7 code controls. Inference for the stored-block meaning of
  the row fields (taken from the RE-009 row layout and the earlier fee-history packets) and for
  the role of the hooked entry points. The items under limits are unresolved.
- Scope included: the fee-history future `0x2a1fd20..0x2a21c6d` from its unresumed state to its
  return, with every callee that runs on these inputs (32 FDEs, listed in `verify.py`):
  percentile admission `0x2a20053..0x2a200b4`, range reader, blocking scan and row projection, per-block body, receipt copy `0x234ae90`, reward
  window and its sorts, chain-spec lookup, tail with the blob fee helper and wide division, and the
  vector growth functions with their `finish_grow`.
- Scope excluded: the value decoder `0x26985d0` (hooked; RE-009 maps it), tokio's task harness,
  the typed lookup `0x2a06530`, the row drop `0x230e6e0`, the error conversion `0x1705060`, the
  node's response to a panic, selectors other than an explicit number, and the variable
  chain-spec kind (interpreted alone by
  [base-fee params](../RE-011-node115-fee-history-base-fee-params/README.md)).

## Reproduce

```sh
python3 -B research/work-items/RE-011-node115-fee-history-whole-future/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
(cd research/work-items/RE-011-node115-fee-history-whole-future && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3 (standard library plus `tools/x86_115.py`, `elf_index.py`, `fde_extents.py`),
rustc/cargo 1.95.0, Ubuntu 24.04 x86-64. The verifier authenticates the digest and asserts the
static facts. It drives every case twice (about 3 s) and requires `vectors.tsv` to be
byte-identical (`--write` regenerates it). Then it replays one case after a pending poll, checks
coverage and runs the code controls. The node is never executed and there is no network access.
[offline.log](offline.log) and [tests.log](tests.log) hold the runs.

## Evidence

Coordinates are ELF virtual addresses. FDE ends are exclusive and re-checked.

**One drive.** Each case writes an unresumed future (state byte `+0x2f0` = 0, selector 5,
newest height, count, `Option<Vec<f64>>` percentiles at `+0x10`) and calls `0x2a1fd20` until it
returns. The JoinHandle poll runs the scan `0x2698000` as target code over a sorted key list. The
hooked decoder writes one decoded row per stored height, and the per-block body walks those rows
in the scan's buffer. Every vector the future pushes to starts empty (`0x2a200e1..0x2a20153`: cap
0, pointer `0x10` or 8) and grows through target code. The slots `0x64e7008`, `0x64e6148` and
`0x64e7010` lead to grow_one `0x5963490` (align 16, size 16), `0x43bbcd0` (8, 8) and
`0x59621c0` (8, `0x18`). These start at capacity 4 (`0x59634a5`) and double through
`finish_grow` `0x5963650`/`0x43bd550`, whose `realloc` path is reached. The tail growth calls
`0x2a21462`/`0x2a21542` run only with exactly four blocks (`four-blocks-tail-growth`).

**Row fields read.** These are offsets into the decoded row (RE-009 header and body layout):

| Offset | Field | Reader |
| --- | --- | --- |
| `+0x00`/`+0x08` | base fee `Option<u64>` | body `0x2a20b22`, reward prelude `0x2a20d49`, tail `0x2a21414` |
| `+0x10`/`+0x18`, `+0x20`/`+0x28` | blob gas used, excess blob gas | body, `0x1426c40` |
| `+0x228`, `+0x230`, `+0x238` | gas limit, gas used, timestamp | body, tail, lookup |
| `+0x338`/`+0x340` | transactions (pointer, length; `0x150`-byte envelopes) | `0x2a20d6a`, `0x2a20d71` |
| `+0x380`/`+0x388` | receipts (pointer, length; `0x28` bytes) | `0x2a20d26`, `0x2a20d2d` |

The prelude is skipped when the percentiles are `None` (`0x2a20d19`). Otherwise `0x234ae90` copies
each receipt: its log vector is cloned by `0x23217f0`, then cumulative gas `+0x18` and bytes
`+0x20`/`+0x21` are copied. The copies feed the reward window and are dropped by `0x2310540`
afterwards. The row (cap, ptr, len) of each block is pushed at `0x2a2118f` into the
`Vec<Vec<u128>>` at future `+0x128`. The chain spec comes from the dword at context `+0x3e8`
(`0x2a212dd`), where the context is future `+0x28`. The selected lazy cell's constant kind
supplies the tail parameters (exit `0x2a213b5`).

**The returned value.** `0x2a20a60..0x2a20aef` copy a 0x80-byte `FeeHistory` to the output. It
holds base fees `Vec<u128>` at `+0x00` (from future `+0xc8`), gas-used ratios `Vec<f64>` at
`+0x18` (`+0xe0`) and blob base fees at `+0x30` (`+0xf8`). Blob ratios are at `+0x48`
(`+0x110`), the reward `Option<Vec<Vec<u128>>>` at `+0x60` (`+0x128`) and the oldest block at
`+0x78` (`+0xc0`, via `0x2a215f8`/`0x2a20a4c`). Word 0 = 2^63 is the error and 2^63 + 1 the
pending niche. With `None` percentiles the
reward vector is freed and the field set to the `None` niche (`jo 0x2a21654` ->
`0x2a216e0`). An empty percentile list gives one empty row per block. Each reward row's capacity
equals the percentile count.

Outcomes ([vectors.tsv](vectors.tsv), all equal under fill bytes `0x5a` and `0xc3` for every
unstated row, transaction, receipt, future, context and chain-spec byte):

| Cases | Result |
| --- | --- |
| 22 complete stores | returned `FeeHistory`: n + 1 base and blob fees, n ratios, oldest `newest + 1 - n` |
| `gap`, `reward-order-gap` | error tag 9 after the range read `0x2a0acc0`; the body `0x2a20b22` is never entered |
| `percentile-pair-above-100`, `percentile-descending` | error tag 23 (`0x17`) before the range read |
| `tail-add-overflow` | panic at `0x143e805`, `alloy-eips/src/eip1559/helpers.rs:125:13` |
| `reward-underflow`, `reward-order-restored` | panic at `0x23558a4`, `reth-rpc-eth-types/src/fee_history.rs:34:28`; the tail is not reached |
| `five-blocks-growth` after a pending poll | state 3, then the same value as one poll |

The cases cover one to five blocks and counts capped by 5 and by `newest + 1`. They include
blob fields up to `u128::MAX` saturation, which reaches the local `shld` decode at `0x1437943`.
Zero gas limits give NaN and +infinity ratios. Rewards cover empty, no-transaction, 21- and
24-transaction blocks (both sorts) and u64-edge values. Tail increases and decreases, constant
parameters (8, 2), (50, 6) and (250, 2), all four chain selectors, and neighbouring and
foreign-prefix keys are included. Capacities observed: 4 for up to four pushes, 8 for five to
eight. For example, `four-blocks-tail-growth` ends with caps 8, 4, 8, 4 (base, ratio, blob, blob
ratio). Every sized free in a returned case matches a live allocation of exactly that size. Each
output vector's allocation equals capacity times element size.

**Reward order.** The two `reward-order` stores are the fixture of
[reward-order-3922](../RE-011-node115-fee-history-range-rows/reward-order-3922/README.md):
heights 8 and 9 for a three-block request ending at 10, where block 8 holds three price-6
transactions with cumulative gas 4, 3, 9. Driven as target code, the gap store returns tag 9
after the range read `0x2a0acc0` and without reaching the body `0x2a20b22`. With height 10 restored, the drive enters the body and the
reward-row call `0x2a20e11`, then panics at `0x23558a4`; the tail `0x2a21414` is never reached.
This confirms that packet's claim, which it had derived by combining two paths statically.

**Percentile pairs.** The admission loop `0x2a20090..0x2a200b2` (bytes pinned in `verify.py`)
runs while at least two percentiles remain (`cmp rdx, 2; jb`). It loads the left member
(`0x2a2009a`), fails with tag `0x17` (`0x2a20066`) when that member is above the 100.0 at
`0x459498`, and compares it with the right member (`0x2a200a8`). The last or only member is never
bounded. The four `percentile` stores reuse the fixture of `percentile_pairs_gate_weighted_rewards`
(block 1: base fee 0, gas used 100 of 200, prices 1 and 2 at cumulative gas 50 and 100). Driven
as target code, `[101]` returns reward `[[2]]` and `[50,101]` returns `[[1,2]]` through the range
read, body, reward rows and tail. `[50,101,102]` and `[50,100,99]` return tag `0x17` before the
range read.

**Code controls** (patched bytes; [offline.log](offline.log)), each changing its case:

| Mutation | Case | Change |
| --- | --- | --- |
| pair loop also runs with one element left (`cmp rdx, 1`, `0x2a20093`) | `percentile-101` | tag `0x17` instead of reward `[[2]]` |
| count cap 6 (`0x2a1fe8e`, `0x2a1fe98`, `0x2a1fe9d`) | `capped-seven` | six blocks, oldest `0xf` |
| receipt copy reads `+0x10` for cumulative gas (`0x234af4d`) | `three-blocks-rewards` | rewards `[14,14,14],[0,0,0],[0,0,0]` |
| selector 0 instead of `+0x3e8` (`0x2a212dd`) | `params-50-6` | next base fee `0x11e1a300` instead of `0x13ab6680` |
| grow_one u128 minimum capacity 8 (`0x59634a7`) | `one-block` | caps 8, 4, 8, 4 instead of 4, 4, 4, 4 |
| `jo` -> `jmp` at `0x2a21654` | `three-blocks-rewards` | reward `None` |
| oldest block read from `+0x90` (`0x2a215fb`) | `three-blocks-rewards` | oldest 3 instead of `0xa` |

**Interpreter scope.** 4,185 distinct target instructions in the 32 listed FDEs, none outside.
Hooks replace only:

- the jemalloc entry points `malloc`, `mallocx`, `realloc`, `rallocx` and `sdallocx`: a bump
  allocator that moves on growth and requires sized frees to match;
- `memcpy`, `memmove`, `memset`, `bcmp`, `memcmp`, and the eleven RocksDB entry points;
- the decoder, `spawn_blocking`, `JoinHandle::poll` and `join_error`;
- the typed lookup and the drops `0x29e4c10`, `0x29eaf30` and `0x230e6e0`;
- `format_inner`, `Arc::drop_slow`, the conversion `0x1705060`, the Once slow path and the panic
  entries.

## Implementation and comparison

- `src/evm-rpc/tests/fee_history_future_native.rs` (new, MIT) reads `vectors.tsv`. For each case
  it stores the same blocks, one prefix-0 transaction (gas price = the cap at `+0x40`) and one
  receipt (cumulative gas) per row in `InMemoryEvmRpcBackend`. It sets the case's constant
  `BaseFeeParamsKind`, checks that the request's JSON percentiles parse to the recorded f64 bits
  and sends `eth_feeHistory`.
- A returned native value, serialized by `FeeHistoryResult`, must equal the whole response byte
  for byte. That holds for 22/22 cases.
- Tags 9 and 23 must give -32602 with `invalid block range` (2/2) and `invalid reward
  percentiles` (2/2), the wire forms bound by the
  [request admission](../RE-011-node115-fee-history-request-admission/README.md) packet. The
  panics must give -32603 without a result (3/3); that the node answers a panic this way is an
  assumption.
- `handle_fee_history` needed no change: it already composes the per-block entries, rewards,
  chain-spec parameters and tail as the future does.
- Trailing bound: at `f23a17c10d`, `validate_reward_percentiles` also rejected a last
  percentile above 100.0 or NaN. Those seven lines came from `074264c4c2`, were removed by
  `62fe561a8b` (the request admission `percentile-pair-exits` evidence) and returned with the
  reconcile merge `ec8efcfac9`. `a1956008f6` removed them again while this packet was prepared;
  the drive above confirms that removal through target code. With `f23a17c10d`'s file
  ([tests.log](tests.log)), three tests fail: this packet's test on `percentile-101` (-32602
  instead of reward `[["0x2"]]`), `percentile_pairs_gate_weighted_rewards` and
  `evm_rpc_boundary_and_corruption_behaviors`. The request admission
  `percentile-pair-exits/check.py`, which compares a flags model of this loop with the built
  function, reports 73/404 mismatches on that file and 0/404 on this tree.
- Model near misses ([tests.log](tests.log)): six mutations, each applied alone, make the new
  test fail. These are the tail on `BaseFeeParams::FALLBACK` (`params-50-6`), reward rows only for
  blocks with transactions and `oldestBlock` = newest (`three-blocks-rewards`), no next-block
  entries (`one-block`), a six-block cap (`capped-seven`) and the trailing percentile bound
  (`percentile-101`). The six-block mutant returns exactly the native count-cap-6 control's values
  (base fees `0x41..0x46`, oldest `0xf`). All 62 evm-rpc tests pass with the sources restored.

No byte comparison, build identity or progress gate is requested.

## Results and limitations

Metrics: 29 driven stores (22 returned, 4 errors, 3 panics) plus one pending replay. 123 static
facts; 7/7 code controls; 29/29 handler outcomes equal; 6/6 handler near misses rejected; 4,185
target instructions, 0 outside the listed FDEs.

Limits:

- `tools/x86_115.py` models x86-64 and is not hardware.
- The decoder, RocksDB, tokio boundary, typed lookup, row drop, error conversion and allocator are
  hooks. Rows are synthetic and only their stated fields are set; the layout is RE-009's
  checked row and is not re-derived here.
- Transactions are prefix 0 only, because the handler models one gas price per transaction.
  Prefix values are not mapped to transaction variants
  ([reward source](../RE-011-node115-fee-history-reward-source/README.md)).
- Stored base fees are always present (`RpcBlock` has no `None`).
- Only explicit newest heights and the constant chain-spec kind are driven.
- The node's response to a panic is unknown; the wire forms of tags 9 and 23 are taken from the
  request admission packet, not derived here.

Next question: drive the `latest` and `pending` selectors. These run the height resolver
`0x2a21c70` before the range read. Determine its stored-tip source, then compare it with
`compute_fee_history_range` on stores whose newest block differs from the backend tip.
