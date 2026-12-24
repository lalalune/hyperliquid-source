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
has a position, and nothing is compared with Rust here.

## Reproduce

```sh
python3 -B research/work-items/RE-008-node115-begin-block-settlement/settle.py --probe
python3 -m unittest tests.test_begin_block_settlement_115
```
