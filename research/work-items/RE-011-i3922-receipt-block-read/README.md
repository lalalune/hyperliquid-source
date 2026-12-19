# RE-011-i3922-receipt-block-read: #115 eth_getTransactionReceipt when the block cannot be read

- Component ID: evm-rpc (issue #3922, receipt replies, missing state)
- Target release and full SHA-256: node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `697fc96b55` + RE-011-i3922-receipt-blob-gas
- Claim status: observation (instruction facts, converter run in target code); inference where
  marked
- Scope included: the path from the transaction lookup in `eth_getTransactionReceipt` (`0x2a26d40`)
  through the block read to the JSON-RPC error, and its code and message.
- Excluded: the reply when the transaction lookup fails (`0x2a27849`), the `eth_getBlockReceipts`
  block read (`0x2a0bf50` from `0x2a23d76`), and the reply to the join-error and pending arms.

## Reproduce

    python3 -B research/work-items/RE-011-i3922-receipt-block-read/verify.py          # 86 static checks + convert.py --check
    python3 -B research/work-items/RE-011-i3922-receipt-block-read/verify.py --rust   # + Rust replay and mutations

Static only (llvm-objdump, `tools/x86_115.py`). `convert.py` interprets target code with
`x86_115.Machine` and does not run `hl-node`. Output: `offline.log`.

## Evidence

FDE extents: `0x2a26d40..0x2a28300` (handler poll), `0x2a191e0..0x2a195a7` (block-read future),
`0x2b3ddb0..0x2b3e09b` (spawn), `0x2b2be60..0x2b2c4f1` (blocking task), `0x2698f40..0x26990ca`
(block reader, Location `0x644ab80` `db/src/block_reader.rs:29:26`), `0x1705060..0x170517c`
(converter), `0x174c930..0x174cbbd` (message writer), `0x16940b0..0x16941d9` (reader-error Display).

1. The transaction lookup (observation). `0x2a2712c` calls `0x2698760` with Location `0x6444fc8`
   (`evm_rpc/src/evm_store.rs:369:66`). On tag 1 (`0x2a27131`) its 16 bytes at `+0x08` go to
   state `+0x1a8` (`0x2a27152`). The first word becomes the u64 at `+0x28` of the block-read
   future at state `+0xc8` (`0x2a271c9..0x2a27243`). The future is polled at `0x2a27285`.
   Inference: that word is the transaction's block height. It is the only height the future gets,
   and RE-011-i3922-store-block-at-partial and RE-009-node115-block-table-keys show the same
   future's `+0x28` reaching the reader key.
2. The block reader (observation). `0x2698f40` builds the key (`0x26990d0`) and reads it
   (`0x2a0d810`). Three cases all store tag 2 (`None`):
   - a read error: `neg`/`jno` to `0x2699015`, then `0x269901a`;
   - a missing key: `cmpl $1, 0x18(%rsp)` / `jne` to `0x2699036`, `ebp = 2`;
   - a decoder rejection: `0x26985d0` returns 2, then `0x2698ff8`.
3. The blocking task (observation). The future spawns `0x2b3ddb0` (`0x2a1934e`), whose vtable
   `0x6449510` starts with `0x2b2be60`. The task passes the height `0x48(%rsp)` as `%rdx` to
   `0x2698f40` (`0x2b2c078`). For tag 2 it returns tag 2 with `+0x08 = 0` (`0x2b2c08b`) and
   `+0x10 =` the height (`0x2b2c112`).
4. The future result (observation). `0x2a191e0` copies the task result unchanged. The
   exceptions are join failure (tag 3 becomes tag 2 with `+0x08 = 2`, at `0x2a19449`) and pending
   (tag 4 becomes 3).
5. The handler (observation). It sends Pending (3) back (`0x2a27292`). On tag 2 (`0x2a27305`) it
   builds a store error with byte 0 `0x27` (`0x2a27335`, `0x2a273aa`) and the result's 32 bytes
   `+0x08..+0x28` at `+0x08` (`0x2a272c0..0x2a27360`). It calls the converter through GOT
   `0x64e2230` (RELATIVE `0x1705060`) at `0x2a273c2`. The block is read before the receipt
   builder runs.
6. The converter and message (observation, run in target code). Arm 39 of `0x1705060` selects
   -32005 when the u32 at `+0x08` is 1 and -32603 otherwise. `0x174c930` writes reader tags 0 and
   1 with `"{}"` and `0x1725fe0`, which jumps through GOT `0x64e2088` to `0x16940b0`. That
   function's jump table `0x47b390` sends tag 0 to the template at `0x44112c`
   (`invalid block height: {}`) and tag 1 to `0x44e538` (`More than {} archived blocks queried in
   one day`).

### Converter vectors (`convert_vectors.jsonl`)

`convert.py` runs `0x1705060` on a 0x60-byte store error `{0x27, tag, value}`. The converter,
the message writer, `core::fmt::write`, the reader Display and u64 Display all run as target
code. Hooks cover jemalloc, memcpy and the panic entries.

| Reader error | Code | Message |
| --- | --- | --- |
| tag 0, height 0 / 1 / 12345678 / 2^64−1 | -32603 | `invalid block height: <height>` |
| tag 1, 500 | -32005 | `More than 500 archived blocks queried in one day` |

Target mutations, each of which changes the vectors:
- the limit arm compares 2;
- the height arm code becomes -32005;
- the template pointer moves by 1 byte.

So on #115, a transaction whose block cannot be read at its height (missing, a read error, or a
decode failure) makes `eth_getTransactionReceipt` reply error -32603
`invalid block height: <height>`. It does not reply with a receipt, and it does not reply `null`.

## Implementation and comparison

Changes in `src/evm-rpc/src/handlers.rs`:
- `receipt_reply` reads the block by the receipt's height alone. Before, it required the stored
  hash to match; #115 keys the read by height only.
- A missing block now returns `invalid_block_height(height)` (-32603). Before, it wrote the
  stored logs without a base fee.
- The block read now comes before the blob-gas derivation, as in #115.
- New `pub fn invalid_block_height`.

New test `receipt_block_read_115.rs`:
- It replays the 4 tag-0 vectors through `eth_getTransactionReceipt`. The block is stored at
  another height, and each reply equals `{"code":-32603,"message":"invalid block height: N"}`.
- It checks that a block stored at the height with a different hash is still read.
- It checks that an unknown transaction stays `null`. That reply is not interpreted here.

Mutation controls (`rust_mutations.py`), 5 of 5 detected: `null` instead of the error, the
height taken from the index, the message `block not found`, code -32001, and the hash filter
restored. The evm-rpc suite passes 116 tests.

## Results and limitations

- 86 static checks, 5 converter vectors, 3 of 3 target mutations, 2 Rust tests, 5 of 5 Rust
  mutations.
- Not interpreted:
  - the reply for a transaction the lookup does not find (`0x2a27849`);
  - the join-error arm (reader tag 2, `Unexpected error (code=40001)` per
    RE-011-i3922-api-error-message);
  - whether `blockHash` in the receipt comes from the block record or the transaction lookup;
  - `eth_getBlockReceipts` for a missing block. It reads through `0x2a0bf50`, whose inner error
    is re-tagged with byte `0x27` too (RE-011-i3922-store-block-at-partial). The Rust store
    still replies `null` there, and that is not checked.
- No progress gate is requested.

Next question: what `eth_getBlockReceipts` (`0x2a238e0`) and `eth_getBlockByNumber` reply for a
height above the head or without a stored block. Does the block-at read `0x2a0bf50` give the same
-32603 `invalid block height`?
