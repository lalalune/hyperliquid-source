# RE-011: emulate the #115 per-block fee-history reward window and validate both Rust models

- Component ID: `evm-rpc` (RE-011, issue #3922, `eth_feeHistory` rewards)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes)
- Source commit / reference commit: base `c058730db1b19288c579f2e53e536d773aefa04c`;
  shared interpreter `tools/x86_115.py` (SHA-256 `9bcfa733…a0f`, printed by `verify.py`)
- Claim status: observation (interpreted target outputs on 508 stated inputs, static
  facts, control results); inference (sort-family shape, tie-order invariance proof);
  unresolved items listed under limits.
- Scope included: window `0x2a20d80..0x2a210d0` of the fee-history future
  `0x2a1fd20..0x2a21c6d` for one block: reward-row constructor `0x2355610..0x23558f1`,
  row growth `0x231e050`/`0x231dc90`, total conversion, row ordering (`0x26ce540`, slot
  `0x64e7018` -> `0x57e6000` and its quicksort tail) and percentile selection.
  Excluded: receipt clone `0x234ae90`, request decoding and percentile validation
  `0x2a2004c..0x2a200b2`, block iteration, response assembly and serialization,
  allocator internals, panic/unwind runtime.

Earlier packets mapped this path statically ([construction](../RE-001-node115-fee-history-reward-construction/README.md),
[reward source](../RE-011-node115-fee-history-reward-source/README.md),
[adapter](../RE-011-evm-fee-history-115/README.md)). None of them interpreted target
code. This packet supplies that missing target-grounded check
for `src/node115-fee-history-reward` and for `evm_rpc::select_weighted_rewards`.

## Reproduce

```sh
python3 -B research/work-items/RE-011-node115-fee-history-reward-emulation/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fee-history-reward/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --test fee_history_native
sha256sum -c research/work-items/RE-011-node115-fee-history-reward-emulation/MANIFEST.sha256
```

Python 3.12.3 (standard library plus the repository's `tools/x86_115.py`,
`elf_index.py`, `fde_extents.py`), rustc/cargo 1.95.0, Ubuntu 24.04 x86-64. The
verifier authenticates the digest, re-derives the static facts, interprets all
cases (about 1.0 million instructions, under 2 s), requires `vectors.tsv` to be
byte-identical and runs the controls. `--write` regenerates the file. Cases are
deterministic (`random.Random(0x115F)`). Nothing executes the node; there is no
network access. [offline.log](offline.log) and [tests.log](tests.log) hold the run.

## Evidence

Coordinates are ELF virtual addresses; FDE ends are exclusive and re-checked.

**Window inputs.** At `0x2a20d80` the future holds the transaction slice in
RCX/RDX (336-byte rows), the cloned receipt pointer in RDI and its length at
`[rsp+0x1b8]` (40-byte rows), the u64 base fee in RAX (zero when the block
record at `0x2a20d49` has none), the percentile
pointer in RBP and their count at `[rsp+0x20]`. The interpreter starts there with
those values and every other register poisoned, and stops at `0x2a210d0`, where
the reward vector is `(cap, ptr, len)` at `[rsp+0x88]` and the ordered rows at
`[rsp+0x168]`.

**Stubs.** Only allocator and panic entries are hooked: the RELATIVE targets of
slots `0x64df480` (alloc), `0x64df588`/`0x64df580` (realloc), `0x64df590`,
`0x64df4a0`, `0x64df498` (allocation error), `0x64df848` (subtract overflow),
`0x64df520` (add overflow) and `0x64df620` (bounds). The `.got` slots are zero in
the file, so each RELATIVE slot is served its link-time value. All other calls,
including both sorts and row growth, run as target instructions.

**Static facts** (`verify.py`, all asserted): six FDE extents; slot `0x64e7018`
targets `0x57e6000`; direct calls `0x2a20e11 -> 0x2355610`, `0x2a2121d -> 0x26ce540`,
`0x2355844 -> 0x231e050`; Locations `0x642d118`, `0x64438f8`, `0x64438e0` name
`z_forks/reth-rpc-eth-types/src/fee_history.rs` 34:28, 68:13 and 70:43; constants
100.0 at `0x459498`, 2^63 at `0x459360` and `0x43efffffffffffff` at `0x458d58`.

**Observed outputs** (`vectors.tsv`, 28 boundary + 480 generated cases):

| Result | Cases |
| --- | ---: |
| reward vector returned at `0x2a210d0` | 472 |
| panic through `0x64df848` at call `0x23558a4`, Location 34:28, index = R14 | 36 |
| first-row underflow (call `0x23558b3`), add overflow (`0x2a21087`), bounds (`0x2a21098`) | 0 |

- The total is the **last receipt of the whole receipt list** (`movsd -0x10(%rbx)`
  at `0x2a20e1b`, RBX = receipt end), converted at round-to-nearest, or +0.0 without
  receipts. It is not the zipped prefix: case `unpaired-receipt-tail` (cumulative
  2,5,8,7,1 with three transactions) yields total 1.0 and does not panic on the
  unconsumed decrease.
- Threshold = `(percentile * total) / 100.0`, then a saturating unsigned cast:
  NaN and negatives give 0, values above `0x43efffffffffffff` give `u64::MAX`
  (case `saturation-2^63`). `rounding-29` (total 100, percentile 29) selects the
  second row, which `percentile / 100.0 * total` would not.
- The cursor is forward-only across percentiles (`unsorted-percentiles`,
  `cast-nan-inf`), stops at the last row, and empty rows give one zero per percentile.
- Ordering: 2..=20 rows use insertion sort `0x26ce540` (strict 128-bit less, stable).
  Longer slices enter `0x57e6000`, which returns for a non-descending slice, reverses a
  strictly descending one in place (`0x57e6100` loop reached) and otherwise tail-jumps
  to `0x57e62d0` with a limit of `2*floor(log2(len|1))` (`0x57e6087` reached). Inference:
  this is the entry shape of an unstable pattern-defeating sort, so ties may be permuted.

**Tie-order invariance (inference, tested).** Rows are ascending by reward, so the
weight sum at each equal-reward group boundary is order-independent. The cursor
leaves a group only when that group's boundary sum is below the threshold, and stops
inside the first later group whose boundary sum reaches it. The selected group, and
hence the reward, is therefore independent of order within groups. The Rust test
reverses every tie group and also uses a stable order; rewards are unchanged on
all 472 returned vectors, 333 of which contain reward ties (138 have more than 20 rows).

**Overflow path.** Built rows telescope to the last zipped cumulative value, so
partial weight sums never exceed `u64::MAX`; `0x2a21087` was never reached.

## Implementation and comparison

- `src/node115-fee-history-reward/lib.rs`: new `block_rewards` composes
  `build_reward_rows`, `sort_unstable_by_key(reward)`, the last-receipt total and
  `select_ordered`; `BlockRewardError` keeps the two native panic classes as values.
- `src/node115-fee-history-reward/tests/native_emulation.rs` (7 tests): construction
  equals the native rows as a multiset and the native underflow index; native rows
  are reward-ordered; the native total bits equal `last as f64`; `select_ordered` on
  the native order and `block_rewards` from raw inputs reproduce all 472 reward
  vectors and all 36 failures; tie permutations are equivalent.
- `src/evm-rpc/tests/fee_history_native.rs`: `select_weighted_rewards` reproduces all
  472 native vectors from the native rows and total.
- `src/evm-rpc/src/fee_history.rs`: the doc comment cited `0x2a20078..0x2a200b4`,
  which is the percentile validation loop (`cmpq $0x64`, `ucomisd` pairs). It now
  cites the selection loop `0x2a20ff8..0x2a210a6` and the native total source.

No model divergence was found; no model code changed except the new composition.

**Negative controls.** Seven interpreter configurations must each change at least
one native outcome (all do; [offline.log](offline.log) shows the first changed
case): `jae`->`ja` at `0x2a21073` (advance on equal) and at `0x2a21078` (pass the
last row; reaches the bounds panic), prefix limit 2->3 at
`0x23556bf`/`0x23557f9`, `setne`->`sete` at `0x2355691`/`0x23557c3`, total
displacement `-0x10`->`-0x38` at `0x2a20e1f`, divisor 99.0 at `0x459498`, and
`cmova`->`cmovo` at `0x2a21057` (no saturation). In Rust, seven near-miss models
(advance on equal, prefix limit 3, zipped-prefix total, divide before multiply,
NaN saturating high, cursor restart per percentile, wrapping fee subtraction) are
each rejected by at least one vector, while the unmutated reference matches all.

## Results and limitations

Metrics: 508 cases, 472 reward vectors and 36 failures equal between interpreted
#115 code and both Rust models; 0 mismatches; 7/7 code controls and 7/7 model
mutants detected; 1,176 distinct target instructions reached.

Limits: `tools/x86_115.py` is a reviewed model of x86-64, not hardware; allocator
and panic stubs replace target code, and allocation failure is not exercised.
Inputs are synthetic; prefix values are raw 128-bit labels, not proven reachable
transaction variants. Tie order beyond the reward vector, native capacities, unwind
cleanup and the panic message are not compared. The window starts after the receipt
clone and ends before the per-block result is stored, so request decoding,
percentile validation, block selection, response JSON and the RPC envelope remain
outside. No byte comparison, build identity or progress gate is requested.

Next question: interpret the per-block loop `0x2a20b0d..0x2a211fb` around this
window (base fee, gas-used ratio, blob fee and blob ratio pushes) from a synthetic
block record, and join `block_rewards` to the hl-node fee-history handler in place
of its fixed latest-window fixture.
