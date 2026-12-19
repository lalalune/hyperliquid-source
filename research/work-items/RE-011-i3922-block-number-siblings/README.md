# RE-011-i3922-block-number-siblings: the other #115 by-number handlers without a block

- Component ID: evm-rpc (issue #3922, block replies, missing state)
- Target release and full SHA-256: node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `59f9c08821` + RE-011-i3922-block-number-missing
- Claim status: observation (instruction facts); inference where marked
- Scope included: how `eth_getBlockTransactionCountByNumber` (`0x2a29310`),
  `eth_getSystemTxsByBlockNumber` (`0x2a288e0`) and `eth_getTransactionByBlockNumberAndIndex`
  (`0x2a29d30`) pass the result of the block-at read `0x2a0bf50` to their reply; when the
  transaction index is decoded.
- Excluded: the selector handling of `0x2a0bf50` itself (RE-011-i3922-block-number-missing); the
  outer serializers of these three methods; the by-hash variants (`0x2a28300`, `0x2a28c80`,
  `0x2a29760`).

## Reproduce

    python3 -B research/work-items/RE-011-i3922-block-number-siblings/verify.py          # runs block-number-missing first
    python3 -B research/work-items/RE-011-i3922-block-number-siblings/verify.py --rust   # + Rust replay and mutations

Static only (llvm-objdump, `tools/x86_115.py`). Nothing runs `hl-node`. Output: `offline.log`.

## Evidence

FDE extents: `0x2a29310..0x2a29754`, `0x2a288e0..0x2a28c72`, `0x2a29d30..0x2a2a0d3`
(handler polls), `0x2a0c2d0..0x2a0c919`, `0x2a0b970..0x2a0bf44`, `0x2a0c920..0x2a0ced9` (their
store awaits), `0x2d07e10..0x2d087d6` (outer poll of eth_getTransactionByBlockNumberAndIndex).

Each handler reads the head through `0x2a06710` from `0x3d8` of the handle (`0x2a294dc`,
`0x2a28ab6`, `0x2a29f33`). It then awaits a store function that calls `0x2a0bf50` exactly once.
RE-011-i3922-block-number-missing shows that `0x2a0bf50` returns tag 2 for `pending` without a
read, and tag 3 (store error `0x27`) when no block can be read at the height. That height is the
head for the named tags, 0 for `earliest`, or the number itself; it is never compared with the
head.

1. `eth_getBlockTransactionCountByNumber` (observation). In `0x2a0c2d0`:
   - tag 3 (`0x2a0c447`) keeps the store error;
   - tag 2 (`0x2a0c540`) becomes `Ok(None)`: byte `0x28` with a zero payload (`0x2a0c546`,
     `0x2a0c549`).

   The handler `0x2a29310` sends Pending (`0x29`) back and treats `0x28` as Ok (`0x2a295d4`).
   Any other byte is a store error. It goes to the converter (GOT `0x64e2230` -> `0x1705060`,
   `0x2a29675`).
2. `eth_getSystemTxsByBlockNumber` (observation). In `0x2a0b970`:
   - tag 3 (`0x2a0bae4`) goes through the converter into the 56-byte result (`0x2a0bb4b`), then
     to `0x2a0bdf0`, past the Ok tag;
   - tag 2 (`0x2a0bbdd`) becomes the `Vec` niche `0x8000000000000000` with Ok tag 3
     (`0x2a0bde7`).
3. `eth_getTransactionByBlockNumberAndIndex` (observation). In `0x2a0c920`:
   - tag 3 (`0x2a0ca86`) goes through the converter (`0x2a0caee`) and gives result tag 3;
   - tag 2 gives result tag 2 (`0x2a0cba0`).

   The outer poll decodes the number (`0x2d10a60` at `0x2d08062`) and the index (`0x2d10750` at
   `0x2d0808b`) before it calls the handler through `+0x18` (`0x2d08143`); see
   RE-011-i3922-paired-request-polls. A bad index is therefore a parameter error before any
   block read.
4. Inference: in all three methods the converted error is the method's JSON-RPC error. The
   converter output is the error member of each handler's result. For `eth_getBlockByNumber`,
   RE-011-i3922-block-number-missing traces that member to the `"error"` writer; these three
   outer serializers are not traced.

Four negative controls are rejected: the count handler treats `0x27` as Ok; the system-txs Err
arm compares 2; tx-by-index `pending` gives result 3; and the index is decoded after the handler.

So on #115, these three methods reply -32603 `invalid block height: <height>` for a height with
no readable block, above the head or not, and `null` for `pending`.

## Implementation and comparison

In `src/evm-rpc/src/handlers.rs`:
- `archive_block`, which the three handlers share, now calls `read_block_115`. Before, a
  missing height replied `null`.
- `eth_getTransactionByBlockNumberAndIndex` decodes the index before the block read.

New test `src/evm-rpc/tests/block_number_siblings_115.rs` (3 tests):
- It replays the four reader-error-0 vectors through each method (12 replies).
- It checks pending, earliest without block 0, and one height above the head; latest, safe,
  finalized and the head number give results.
- It checks that a bad index is -32602 when the block is missing, and that an index past the
  block's transactions is `null`.

Mutation controls (`rust_mutations.py`), 5 of 5 detected:
- `archive_block` back to `null`;
- each handler swallowing the error (3 mutations);
- a block read before the index.

## Results and limitations

- 56 static checks (4 negative controls) after the 90 of RE-011-i3922-block-number-missing,
  3 Rust tests, 5 of 5 Rust mutations. The evm-rpc suite passes.
- Not interpreted:
  - the outer serializers of the three methods;
  - the by-hash variants;
  - the `null` for an index past the block's transactions in `eth_getTransactionByBlockNumberAndIndex`.
    It is kept from before and not traced in `0x2a0c920`.
- No progress gate is requested.
