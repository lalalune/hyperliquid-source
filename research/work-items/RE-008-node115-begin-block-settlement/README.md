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
recipient, and adds universe rows, oracle rows and order books for assets
1 and 2 (copies of the asset 0 world rows with the price replaced; world
setup, like the rest of the RE-006 world). Every position, mode, balance,
set and size total is then written by the target's own actions:

* placements through the copy entry `0x5900070` on the book of the asset
  (RE-006 vector format, as `copy_replay.py` runs them), for assets 0, 1
  and 2;
* isolated mode through the updateLeverage gate `0x447c7d0` (rdi result,
  rsi clearinghouse, rdx user, rcx asset, r8b is_cross, r9d leverage; it
  returns `0x1a2` on success and its commit `0x4203000` writes the row).
  An isolated position's later fill moves the margin into the row's
  isolated balance `+16`.

These actions write the 72-byte position rows, the active set at
clearinghouse `+0x110`, the touched set `+0x128`, the absolute size
totals at `+0xf0` and the balances. Named scenarios require every action
to be accepted; random scenarios keep the target's rejections (for
example a placement under the minimum order value, error 1).

One world byte is set by the script: clearinghouse `+0x509` (read at
`0x44802e5` in `0x447fe90`) is 50. The cross-margin fold in `0x448b800`
divides by min(position leverage, that byte) and faults at `0x448b85a`
when it is 0. RE-010 notes that the byte is stored with the trade terms;
the RE-006 world does not write it. With it 50, every leverage used here
(3 to 20) is below it, so its exact value does not enter the results.

The funding row's samples give positive and negative rates. The rate map
the row loop builds is passed on to the settlement unchanged. Position
rows are asset `+0`, mode `+8` (u32), leverage `+12` (u32), isolated
balance `+16`, size `+24` and three funding accumulators from `+32`.

18 scenarios (8 named, 10 from seed `0x44770f0`), each run with 1, 2 and
4 threads (LIFO pops) and with 4 threads and FIFO pops: 58 payment
records. The record time equals exchange `+0x60` in every record. The
same lines come out of all four configurations in 18/18 scenarios, while
the split differs (joins 18, 54, 74, 74). With FIFO pops, 45 pops took an
older job than LIFO would.

Coverage in the vectors (89 position rows):

* rows on assets 0, 1 and 2 (50, 25 and 14 rows), all written by fills;
* long and short positions, cross and isolated (74 rows mode 0, 15 rows
  mode 1, the isolated ones set by the gate);
* 3 rows with size 0 (a gate-created isolated row before any fill);
* 22 accounts with more than one row;
* 30 accounts with no position;
* 8 scenarios with every account selected (`+0x140` = 1);
* 27 records whose notional times rate is fractional and positive, and 21
  where it is fractional and negative;
* 5 scenarios whose payments do not sum to zero, so the residual goes to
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

## Two dexes (`settle.py --dexes`)

`scenario_dexes` builds a second clearinghouse at exchange `+0x1338`
(stride `0x510`, count `+0x1340` = 2), dex id 1 at `+0x50`, its assets
numbered 10000 and up, with the same users and its own funding row in
exchange `+0x4630`. Its positions also come from target fills on its own
books and from the gate (asset 10000 isolated for A). Four scenarios:
`two_dexes`, `two_dexes_all` (both dexes select all), `two_dexes_two_assets`
(dex 1 with assets 10000 and 10001, select all on dex 1 only) and
`second_dex_only` (no position on dex 0). Users A and C hold positions on
both dexes in the first three.

The target calls the settlement `0x44770f0` once per dex, dex 0 then dex
1, each with the full rate map of both dexes, and calls `0x51fc8f0` once
per dex. Only the assets of that dex's universe are settled. The record
vector is in begin_block's frame and is reused by the next dex, so the
script reads the records at each `0x51fc8f0` call. The four scenarios
give the same lines with 1, 2 and 4 threads (LIFO) and 4 threads (FIFO)
(`dexes.log`).

The Rust test splits each two-dex line into one line per dex and checks
each through both ledgers with the full rate map, as the target passes
it: all four scenarios match, and a record payment of dex 1 one larger
fails in both ledgers. A first version read the records after
begin_block returned and got dex 1's records for both dexes; that
mismatch was in the probe, not in Rust.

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

* World setup, not target-written: the universe, oracle rows and books of
  assets 1, 2, 10000 and 10001, the second clearinghouse (built as the
  RE-006 world builds the first), the funding rows and samples, and the
  byte at clearinghouse `+0x509`.
* Zero leverage cannot be reached through a target action: the wire
  leverage of updateLeverage is NonZeroU32 (RE-008-i3926-position-leverage-
  nonzero-115, RE-010-i3929-update-leverage) and the gate commits the
  given leverage. So the zero-leverage path `0x4204018` and the store at
  `+0xa8` are not reached here. RE-010's update-leverage, leverage-reset
  and residual-leverage packets cover them with synthetic state.
* The deque stub picks which local job runs next. Stolen jobs and other
  threads are not modelled; RE-010's right-handoff and right-wake packets
  cover the latch paths.

## Reproduce

```sh
python3 -B research/work-items/RE-008-node115-begin-block-settlement/settle.py --probe
python3 -B research/work-items/RE-008-node115-begin-block-settlement/settle.py --check
python3 -B research/work-items/RE-008-node115-begin-block-settlement/settle.py --controls
python3 -B research/work-items/RE-008-node115-begin-block-settlement/settle.py --dexes --check
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_settlement_115
python3 -m unittest tests.test_begin_block_settlement_115
```
