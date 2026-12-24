# RE-008 #3919: node #115 settlement 0x44770f0 run whole inside begin_block

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. The node was not run; `settle.py`
interprets its code in `tools/x86_115.py`.

## Question

`begin_block` 0x54a9c70 settles each dex through `0x44770f0` at
`0x54aa241`. Earlier packets cut that call at its entry
([RE-008-node115-begin-block-distribute-funding](../RE-008-node115-begin-block-distribute-funding/))
or ran the settlement from another caller with the rayon scheduler
`0x3d9cb20` replaced by a contract
([RE-010-node115-exchange-funding](../RE-010-node115-exchange-funding/)).
Can the settlement run whole, with its real rayon split, inside
`begin_block`?

## Stubs

Everything on the settlement path is target code except these three
(`settle.py`, class `Settle`):

* `0x5bbd780` returns the address of rayon's `WORKER_THREAD_STATE` slot
  (target: `fs:[0]-0x488`). The stub returns `TLS`, a zeroed block with
  `[TLS] = WORKER = TLS+0x100`, `[WORKER+0x110] = REGISTRY = TLS+0x300`
  and `[REGISTRY+0x208]` = the thread count.
* `0x3b914d3` and `0x3b914f4`, two `mov rdx, fs:[r15]` with `r15 = -0x488`
  (the same slot, read directly). `tools/x86_115.py` ignores segment
  prefixes, so the two instructions are replaced by `rdx = WORKER`.
* `0x432bd30` pops from the worker's local deque (`WORKER+0x118` queue,
  `+0x120` slots, `+0x128` = 32 slots). The target's own push writes each
  job (pointer, vtable) at slot `[QUEUE+0x108]` and increments it. The
  stub returns the last job (`order="lifo"`, rayon's local order) or the
  oldest one still queued (`order="fifo"`), and 0 when the deque is
  empty.

Also as in the `--through` run: `0x51fc8f0` is cut at its entry (its
arguments are recorded), and the phase timer record at `0x54aa9a2` is
skipped.

## Blocker removed

Without the `fs` replacement, `0x3b914c0` finds no worker and takes the
global-registry path `0x5bbc210 -> 0x5c87d50 -> 0x5bbd570 -> 0x5bbc310 ->
0x5bc07a0 -> 0x5c9a340`, which stops at the `getenv` call `0x5c8198d`
(`RAYON_NUM_THREADS`). With one user no split happens and this path is not
reached.

## Result (`probe.log`)

Users with no positions and the filter bypassed (clearinghouse byte
`+0x140` = 1). For 1 to 6 users and 1, 2 or 4 threads the run reaches the
phase end `0x54aa9df`. On the way the target calls the collect step
`0x3c6d940`, the scheduler `0x3d9cb20`, the bridge `0x3ebf5a0` (recursing
on each split), the join `0x3b8b8c0` (once per split), the mapper
`0x3914040` (once per leaf chunk), the per-user body `0x4205370` once per
user, the reduce `0x35c3610` and the collection `0x3d73430`, then
`0x51fc8f0`. With 6 users and 4 threads there are 5 joins and 6 leaf
chunks.

This is a reachability result only. No payment is made, because no user
has a position. The comparison with Rust is in the next section.

## Positions and the comparison with Rust (`settle.py --check`, `--controls`)

Each scenario builds the RE-006 world with three to six users and the fee
recipient. The positions in asset 0 come from the target's own fills:
placements through the copy entry `0x5900070` (RE-006 vector format, as
`copy_replay.py` runs them). These fills write the 72-byte position rows,
the active set at clearinghouse `+0x110`, the touched set `+0x128`, the
absolute size total at `+0xf0` and the balances. On top of those
target-written rows the script adds the following directly, in the same
layout. They are synthetic, not written by the target:

* rows for assets 1 and 2 (copies of a fill-written row with the asset,
  mode, isolated balance and size replaced, and zero accumulators);
* isolated mode (mode 1 and an isolated balance) on some fill-written rows;
* the absolute size totals for assets 1 and 2;
* oracle rows for assets 1 and 2 (copies of the asset 0 row with the
  price replaced).

The funding row's samples give positive and negative rates. The rate map
the row loop builds is passed on to the settlement unchanged. Position
rows are asset `+0`, mode `+8` (u32), leverage `+12` (u32), isolated
balance `+16`, size `+24` and three funding accumulators from `+32`.

18 scenarios (8 named, 10 from seed `0x44770f0`), each run with 1, 2 and
4 threads (LIFO pops) and with 4 threads and FIFO pops: 55 payment
records. The record time equals exchange `+0x60` in every record. The
same lines come out of all four configurations in 18/18 scenarios, while
the split differs (joins 18, 54, 80, 80). With FIFO pops, 54 pops took an
older job than LIFO would.

Coverage in the vectors:

* long and short positions, cross and isolated (modes 0 and 1);
* 8 accounts with more than one row;
* 45 accounts with no position;
* 5 scenarios with every account selected (`+0x140` = 1);
* 26 records whose notional times rate is fractional and positive, and 21
  where it is fractional and negative;
* 8 scenarios whose payments do not sum to zero, so the residual goes to
  the largest notional.

`src/exchange/tests/begin_block_settlement_115.rs` rebuilds each scenario
in Rust and runs it two ways: through `FundingLedger::distribute` (which
calls `distribute_with_margin`) with tree positions, and through
`CompactFundingLedger::distribute`. Every changed field matches the
target in all 18 scenarios, in both ledgers: cross balances, isolated
balances, sizes, the three accumulators, the absolute size totals, the
touched set and the records passed to `0x51fc8f0` (asset, payment, size,
rate, notional, user, time). No Rust change was needed. Each of three
vector edits (a record payment, an input cross balance, the rate map
emptied) makes the line fail in both ledgers.

Jump controls on `cross_positive`, `three_assets` and `six_users` with 4
threads (`settle.log`):

* Inverting the reduce's list joins `0x3ebf756` and `0x3ebf763` changes
  3/3 scenarios.
* Inverting the bridge's split decisions `0x3ebf5df` and `0x3ebf673`
  changes 0/3 results. The joins drop from 14 to 0, so the whole map runs
  in one chunk. A sequential run gives the same result as the split runs,
  which agrees with the thread-count result above. These two are
  therefore not controls that must fail.

## Limits

* Asset 0 positions are target-written. Rows for assets 1 and 2 and the
  isolated mode are written by the script in the target's layout.
* Every row has leverage 20 from the fills, so the zero-leverage path
  `0x4204018` (secondary store `+0xa8`) is not reached here. RE-010
  covers it.
* The deque stub picks which local job runs next. Stolen jobs and other
  threads are not modelled; RE-010's right-handoff and right-wake packets
  cover the latch paths.
* One dex only.

## Reproduce

```sh
python3 -B research/work-items/RE-008-node115-begin-block-settlement/settle.py --probe
python3 -B research/work-items/RE-008-node115-begin-block-settlement/settle.py --check
python3 -B research/work-items/RE-008-node115-begin-block-settlement/settle.py --controls
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_settlement_115
python3 -m unittest tests.test_begin_block_settlement_115
```
