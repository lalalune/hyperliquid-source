# RE-011: the node #115 HyperEVM builder's transaction selection, and the leftovers it writes back into its pool

- Component ID: `evm` (issue #3918; follows `RE-011-i3918-builder-nonce-prune`, which left open what the builder
  writes back into the pool it took (`0x29a8995..0x29a89b7`, the value at `[rsp+0xa0]`)).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: repository `origin/main` at submission. No external source used.
- Claim status: observation (cited instruction bytes and tables, checked by `emulate.py`; interpreted runs of the
  target's instructions) plus inference (the names "tip", "base fee", "gas limit", "account nonce", "leftovers").
- Scope included: builder `0x29a6b90` (FDE `..0x29a9e57`) from its transaction-loop head `0x29a6f08` to the loop
  exit `0x29a86de`, every path that does not enter revm, plus the write-back `0x29a86de..0x29a89b7`.
- Scope excluded: revm (`0x433e7a0`) and everything after a successful revm call except its effect on the block's
  gas used (`0x29a8183..0x29a819d`, cited by `RE-011-i3918-builder-receipt-row`); the account read `0x3d48970`
  (hooked); the account-read error arm (tag 2, `0x29a7137..0x29a76c2`); the other two builders `0x5601e50` and
  `0x5605ee0` (not interpreted here); the sender-row niche tag 5 (`0x29a732c`, `0x29a784d`). No byte window is
  added and no gate changes. The binary is never executed.

## Reproduce

```sh
python3 tools/artifacts.py verify
(cd research/work-items/RE-011-i3918-builder-leftovers && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3918-builder-leftovers/emulate.py   # static checks, 19 blocks, 6 mutations
python3 -B research/work-items/RE-011-i3918-builder-leftovers/mutate.py    # model mutations (restores the file)
(cd src/evm && cargo +1.95.0 test --offline --locked --test builder_leftovers_115)
```

`emulate.py` needs Python 3 and `tools/x86_115.py` (capstone). Without `--write` it fails when a static check
fails, a block halts, a target mutation is not detected or `cases.tsv` differs from a fresh interpretation.

## Evidence

How a block runs (`emulate.py` docstring has the full list): an empty pool `(0, 8, 0, 0, 0)` receives one
`sender -> Vec<0x160-byte pool row>` per sender through the real replace-insert `0x4210ce0`; the real queue build
`0x42124c0` makes the heap at `[rsp+0x1d8]` with the case's base fee (as `0x29a6e24` does); then the loop runs
from `0x29a6f08` with real code for the heap pop/push, ring and tree searches, remove, replace-insert and Vec
growth. Hooked: the account read `0x3d48970` (tag 1 and the nonce at `+0x48`; tag 0 for an absent account),
the transaction hash `0x22da790`, the transaction drop `0x29e3f40` (recorded), the revm error drop `0x29e12d0`,
the five TxEnv fills (GOT `0x64dfb10/b38/b20/b30/b28`), jemalloc and libc. The revm call `0x29a7bb2` is not
entered: `Ok` adds the case's gas to `[rsp+0x50]` (saturating, as `0x29a8183` does), bumps the account nonce and
resumes at `0x29a6f08`; `Err` stores tag 1 at `[rsp+0x2e0]` and resumes in the real Err arm `0x29a7bb8`.
Finally `0x29a86de..0x29a89d8` runs with calls stubbed and the pool slot `[rsp+0x68]` is read.

19 blocks (`cases.tsv`; the `input` column holds each block's pool, account nonces, base fee, gas limit and
revm results): empty; one sender in order; absent account; tips ordering senders; a sender's next tip
reordering it; equal tips; the priority cap; a nonce gap; stale nonces; fee cap below the base fee, first and
later row; fee cap equal to the base fee; block gas deferral; gas used rather than gas limit counted; a row too
big for an empty block; exact fit; revm `Err` followed by a gap; all five tx types; 70 senders (tree pool, 40
fit, 30 deferred).

Observed:

- Order: the heap pops the highest `(tip, sender)`: `None` (fee cap below base fee) below any `Some`, equal tips
  higher address first (`c3, b2, a1`). Tip = fee cap - base fee, capped by the priority cap for types 2..4
  (fee 500 / cap 5 loses to fee 40 / cap 1000 at base fee 10); fee cap equal to the base fee is `Some(0)` and
  executes. After each pop the sender is pushed again with its next row (`0x29a7aa2`, `0x29a7ca4`), so a lower
  next tip lets another sender in between (`a1:0 b2:0 a1:1`).
- Tip `None` (`0x29a6f6d` -> `0x29a7000`): the sender's whole remaining vector is removed (`0x3ce81a0`) and
  inserted into a new pool at `[rsp+0xa0]` (`0x29a71cb`), including rows with a high fee behind it.
- Lowest nonce above the account nonce (`0x29a71ee` -> `0x29a76dc`): the whole vector moves to `[rsp+0xa0]`
  (`0x29a7a03`). An absent account compares as nonce 0 (`0x29a76c4`).
- Lowest nonce below it (`0x29a7745`): the row is popped and dropped (`0x29a7871`); the sender is pushed again
  with its next row.
- Equal (`0x29a7200`): the row is popped. Gas test `0x29a73c4..0x29a73e1`: `gas_used.saturating_add(gas_limit) >
  block_gas_limit`, gas limit read per type through the jump table `0x6009d4` (the qword after the nonce of
  table `0x602d58`). Over the limit with `gas_used == 0` (`0x29a73e6`): the row is dropped (`0x29a75b0`) and the
  sender is not pushed again, so its later rows stay in the taken pool (`a1=1` in `queue_left`). Over the limit
  otherwise: the row goes back on the vector and the vector moves to `[rsp+0xa0]` (`0x29a76a2`); other senders
  can still fit. An exact fit (`60000 + 40000 = 100000`) executes. The test uses gas used, not earlier limits
  (`used-gas-not-limit`).
- revm `Err`: the row is dropped (`0x29a7c03`) and the account nonce is unchanged, so the sender's next row is a
  nonce gap and moves to the leftovers (`revm-err-then-gap`).
- After the loop (heap pop returns tag 2, `0x452990`) the taken pool `[rsp+0x10]` is dropped (`0x29a884d..`) and
  the 0x28 bytes of `[rsp+0xa0]` are written into the lane's pool slot `[r15] = [rsp+0x68]`
  (`0x29a86de` -> `[rsp+0x4d0]` -> `[rsp+0x830]` -> `0x29a8995..0x29a89b7`): all 19 blocks.
- Static (`static_checks`): the FDE; GOT `0x64e6e30 -> 0x4210ce0`, `0x64e6e20 -> 0x42124c0`, `0x64e6e38 ->
  0x433e7a0`, `0x64e6e68 -> 0x42114e0`; the three leftovers inserts and their `lea rdi, [rsp+0xa0]`; heap pop and
  pushes, drops, account read and hash calls; the write-back bytes; the gas jump table.
- Target mutations, all detected: gas test inverted (`0x29a73e1`), empty-block test inverted (`0x29a73e6`),
  nonce match inverted (`0x29a71ee`), gap/stale swapped (`0x29a76da`), `None` tip treated as `Some`
  (`0x29a6f6d`), the `0x29a71cb` insert redirected.

Inferred: the 0x28-byte value is the lane's pool for its next block; rows dropped there are lost to this node;
the taken pool's remnants (senders stopped by an oversized row) are lost with it. Afterwards the other lane's
pool is pruned with the block's nonces (`RE-011-i3918-builder-nonce-prune`).

## Implementation and comparison

`src/evm/src/block_select.rs` (new): `SelectableTx`, `effective_tip`, `Executed`, `Selection` and
`select_block`, which runs the loop above over an `EvmPool` (`block_nonces`) with an account-nonce callback and
an execute callback, returning the included rows with their receipt gas, the dropped rows in order, the
leftovers pool (replace-insert count rule of `RE-001-node115-evm-pool-replace`), the discarded remnants and the
block's gas used. `src/evm/tests/builder_leftovers_115.rs` replays all 19 rows of `cases.tsv` (executed order,
drops, leftovers and count, remnants, write-back) plus tip and saturation boundaries. `mutate.py`: model
mutations of `block_select.rs`.

## Results and limitations

- Static checks pass; 19 of 19 blocks complete; 6 of 6 target mutations detected; the Rust model matches all rows.
- Not established: the other two builders (same call pattern through GOT `0x64e6e30`, not interpreted); the
  account-read error arm; how the executor's caller feeds pools (`EvmPools` and `select_block` are not wired into
  `hl-node` or `executor.rs`). No byte identity is claimed. No gate change is requested.

Next question: interpret the same loop in `0x5601e50` and `0x5605ee0`, then wire `select_block` and the pool
write-back into the executor's block build.
