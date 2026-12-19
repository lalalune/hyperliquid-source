# RE-011: the node #115 HyperEVM builders record each sender's last nonce and prune the other lane's pool with it

- Component ID: `evm` (issue #3918; follows `RE-011-i3918-builder-receipt-row`, which left open what `0x2dc89a0`
  records per transaction and where the builder's per-transaction maps go after the loop).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: repository `origin/main` at submission. No external source used.
- Claim status: observation (cited instruction bytes and jump tables, checked by `emulate.py`; interpreted runs
  of the target's instructions) plus inference (the names "sender", "nonce", "pool", "small" / "big"; see below).
- Scope included: in each builder `0x29a6b90` (FDE `..0x29a9e57`), `0x5601e50` (`..0x5605ed6`) and `0x5605ee0`
  (`..0x5609de8`): the pool take before the transaction loop, the per-transaction call of the `L1Map` insert
  (`0x2dc89a0` / `0x4ddab60`) and which transaction field and 20-byte slot feed it, and the call through GOT
  `0x64e6e68` (pool prune `0x42114e0`) after the loop: which pool and which map it receives.
- Scope excluded: what the builder writes back into the pool it took (the leftovers, `0x29a8995..0x29a89b7`);
  the queue build `0x64e6e20` and the prune body (byte-matched and interpreted in `RE-001-node115-evm-pool-queue`
  and `RE-001-node115-evm-pool-prune`); revm itself; the `L1Map` demotion of a tree below 32 rows (a block's map
  only grows). No byte window is added and no gate changes. The binary is never executed.

## Reproduce

```sh
python3 tools/artifacts.py verify
(cd research/work-items/RE-011-i3918-builder-nonce-prune && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3918-builder-nonce-prune/emulate.py   # static checks, 72 runs, mutations
python3 -B research/work-items/RE-011-i3918-builder-nonce-prune/mutate.py    # model mutations (restores files)
(cd src/evm && cargo +1.95.0 test --offline --locked --test builder_nonce_prune_115)
```

`emulate.py` needs Python 3 and `tools/x86_115.py` (capstone). `emulate.py --write` regenerates `cases.tsv`
(about 25 s). Without `--write` it fails when a static check fails, a run halts, the three builders disagree, a
map differs from last-write-wins, the take / prune / hand-off differs from the statement below, the type probe
differs from the pool's nonce table, a target mutation is not detected, or `cases.tsv` differs. `offline.log`
holds the commands and output.

## Evidence

How the runs work:

Each case is one stitched interpretation of a builder in `tools/x86_115.py`, with a state object `S` (the
builder's second argument) holding two marked 0x28-byte pools and the lane flag (third argument) 0 or 1:

1. From the builder's entry to the transaction loop's iterator call (`0x29a6f18`, `0x56022d3`, `0x560636a`),
   every call stubbed. Observed: which pool slot is replaced by an empty pool `(0, 8, 0, 0, 0)` and which
   pool's bytes are handed to the queue build at `[rsp+0x10]`.
2. Per transaction: from the tx-type jump (`0x29a80a1`, `0x5603435`, `0x5607436`) to the return of the insert
   (`0x29a812c`, `0x56034b8`, `0x56074c4`), all real code: the insert and everything it reaches (ring search
   `0x24ca200`, ring insert `0x24bd500`, ring to B-tree `0x23a1bd0`, B-tree insert `0x26d5f20`, ...). Stubbed:
   jemalloc allocate/reallocate/free and libc `memcpy`/`memmove`/`memset`/`memcmp`. The harness writes the
   transaction tag, the candidate nonce slots and the 20-byte key slot; afterwards it decodes the map
   (ring of 32-byte rows, or B-tree nodes with keys at `+0x60`, values at `+0x8`, length at `+0x13e`,
   edges at `+0x140`).
3. From the loop exit (`0x29a86de`, `0x5603a77`, `0x5607a7e`) to the prune call (`0x29a89d8`, `0x5603d95`,
   `0x5607d74`), every call stubbed. Observed: `rdi` (which pool) and the 32 bytes at `rsi` (which map).

12 cases (empty block; one sender; the same sender later with a lower and with rising nonces; unsorted
senders; senders inserted at the front of the ring; nonces 0, `u64::MAX - 1`, `u64::MAX`; all five tx types;
64 senders; 64 then a repeat; 65 senders, which promotes the ring to a B-tree; 120 senders plus updates in the
tree) x 2 flags x 3 builders = 72 runs.

Observed (`cases.tsv`, `offline.log`):

- All 72 runs complete; the three builders agree on every case.
- Take: flag 0 empties pool `S+0x2240` (`S+0x3eb8`, `S+0x3348` in the other two builders) and hands its bytes to
  the queue build; flag 1 does the same with `S+0x25f0` (`S+0x4268`, `S+0x36f8`).
- Prune: with flag 0 `rdi` is the flag-1 pool and with flag 1 the flag-0 pool, i.e. the pool the builder did
  not take. `rsi` points to exactly the map the inserts built (all 72 runs).
- Insert: the key is the 20-byte slot at `[rsp+0xd0]` (`0x70`, `0x80`), the same slot the per-address gas map
  of `RE-011-i3918-builder-receipt-row` uses. The value is one transaction qword chosen by tx type through the
  jump tables `0x6009fc` / `0x927e10` / `0x927e4c`: tx-relative `0x70, 0x68, 0x78, 0x88, 0x78` for types 0..4
  (type probe with a distinct sentinel in each candidate slot). The pool's nonce table `0x7bd9c0`
  (`RE-001-node115-evm-pool-prune`, `RE-001-node115-evm-pool-queue`) is `0x80, 0x78, 0x88, 0x98, 0x88` for a
  352-byte pool row whose transaction starts at `+0x10`: the same five fields.
- Every map equals "last write wins" per key in key order: a later transaction of the same sender replaces
  the value whether it is lower or higher. The ring holds 64 rows; the 65th distinct key turns it into a tree.
- Static (`static_checks`): the five FDEs; GOT `0x64e6e68 -> 0x42114e0`, `0x64e6e38 -> 0x433e7a0` (revm);
  the insert calls `0x29a8127`, `0x56034b3`, `0x56074bf`; the prune calls; the four nonce-select arms in each
  builder (`mov rdx, [rsp+disp32]`, displacements tx + `0x68/0x70/0x78/0x88`); revm's `Err` arm
  (`0x29a7bb8..0x29a7bc0`, `jmp 0x29a6f08` at `0x29a7c10`) returns to the loop head without reaching the
  insert, so only transactions revm accepts (success, revert or halt) are recorded.
- Target mutations (`0x29a6b90` / `0x2dc89a0`), all detected: take the other pool (`0x29a6cb8` cmovne ->
  cmove), prune the taken pool (`0x29a89c7`), read another field for types 2 and 4 (`0x29a80d1` disp), promote
  below 64 rows (`0x2dc8b33` setae -> setb), keep the old value of an existing key (`0x2dc8c76` rax -> rdx).

Inferred: the 20-byte key is the transaction's sender (the pool is keyed by account and the queue pops each
account's lowest nonce), the qword is its nonce (the pool's five nonce offsets), and flag 0/1 is the small/big
lane (`RE-011-node115-evm-dual-block-and-core-writer`: `0x2c71250(self, is_big)`). So after each block the
other lane's pool loses every transaction of a sender whose nonce is at or below the nonce that sender last
used in this block.

## Implementation and comparison

`src/evm/src/block_nonces.rs` (new): `IncludedNonces` (last write wins), `pool_roles(kind)` (own pool taken,
other pool pruned), `EvmPool::prune` (the `0x42114e0` rules from `RE-001-node115-evm-pool-prune`: keep nonces
strictly above the limit in order, drop an emptied sender, lower the count saturating, skip absent senders),
`EvmPools::take_for_block` / `prune_after_block`. `src/evm/src/executor.rs`: `BlockOutput::nonce_by_sender` is
recorded for every accepted transaction (including reverts), not for rejected ones.
`RE-011-node115-part-evm-01-proof/source.sha256` and its manifest are re-pinned for `executor.rs`.

`src/evm/tests/builder_nonce_prune_115.rs`: all 72 rows of `cases.tsv` (roles and maps), prune boundaries
(equal removed, order kept, emptied sender dropped, absent sender skipped, limits 0 and `u64::MAX`, saturating
count), the cross-lane take and prune, and the executor recording a revert but not a rejected transaction.
`mutate.py`: 5 of 5 model mutations detected (highest instead of last, `>=`, small prunes itself, count not
lowered, reverts not recorded).

## Results and limitations

- Static checks pass; 72 of 72 runs complete with the three builders agreeing; 5 of 5 target mutations and
  5 of 5 model mutations detected; the Rust model matches all 72 rows.
- Not established: the pool contents written back after the block (`0x29a8995..0x29a89b7`) and how the
  executor's caller feeds pools; `EvmPools` is not wired into `hl-node`. No byte identity is claimed for the
  builders. No gate change is requested.

Next question: what the builder writes back into the taken pool after the loop (the queue's leftovers at
`[rsp+0xa0]`) and where the receipt-row Vec goes (`[rsp+0x70]` read at `0x29a870e`).
