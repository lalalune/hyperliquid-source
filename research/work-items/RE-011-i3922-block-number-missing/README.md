# RE-011-i3922-block-number-missing: #115 eth_getBlockByNumber and eth_getBlockReceipts without a block

- Component ID: evm-rpc (issue #3922, block replies, missing state)
- Target release and full SHA-256: node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `0878c21fc2`
- Claim status: observation (instruction facts); inference where marked
- Scope included: the selector handling of the block-at read `0x2a0bf50`; how
  `eth_getBlockByNumber` (`0x2a24880` -> `0x2a0b330`) and `eth_getBlockReceipts` (`0x2a238e0`)
  pass its result to the reply; the outer poll and response serializer of `eth_getBlockByNumber`.
- Excluded: the reader error 1 arm (daily archive limit); `eth_getBlockByHash` with a known hash
  and no block; the three sibling awaits `0x2a0b970`, `0x2a0c2d0` and `0x2a0c920`
  (system transactions, transaction count, transaction by number and index); BlockId tag 2 of
  `eth_getBlockReceipts`.

## Reproduce

    python3 -B research/work-items/RE-011-i3922-block-number-missing/verify.py          # 90 static checks + converter
    python3 -B research/work-items/RE-011-i3922-block-number-missing/verify.py --rust   # + Rust replay and mutations

Static only (llvm-objdump, `tools/x86_115.py`). The converter vectors are run in target code by
`RE-011-i3922-receipt-block-read/convert.py --check`, which this verifier calls. Nothing runs
`hl-node`. Output: `offline.log`.

## Evidence

FDE extents: `0x2a24880..0x2a24bd8` (eth_getBlockByNumber inner poll, Location `0x6445690`
`evm_rpc.rs:332:38`), `0x2a0b330..0x2a0b969` (materializer), `0x2a0bf50..0x2a0c2ce` (block-at read),
`0x2a238e0..0x2a2487f` (eth_getBlockReceipts poll), `0x2d058b0..0x2d062ec` (outer poll),
`0x260aba0..0x260adae` (response serializer), `0x2a06710..0x2a07039` (head read),
`0x2698b20..0x2698f31` (hash lookup).

1. The block-at read takes no head comparison (observation). `0x2a0bf50` loads the selector tag
   `(%rbx)`, the number `+0x08` and the head `+0x18` (`0x2a0bf82..0x2a0bf89`) and jumps through the
   table `0x6012b4`:
   - entries 0, 1, 2 (latest, finalized, safe) go to `0x2a0bfb7` and keep the head;
   - entry 3 (earliest) goes to `0x2a0bfb5`, `xorl %edi, %edi`;
   - entry 5 (number) goes to `0x2a0c006`, `movq %rax, %rdi`;
   - entry 4 (pending) goes to `0x2a0c265`, `movl $0x2, %r12d`, and stores output tag 2 at
     `0x2a0c1e6` without a read.

   The height goes to the inner future at `+0x28` (`0x2a0c05b`), which is polled through
   `0x2a191e0` (`0x2a0c08e`). No `cmp` or `sub` of `%rdi` lies between the dispatch and the poll.
   An inner Err (tag 2, `0x2a0c156`) becomes output tag 3 (`0x2a0c15c`) with store error `0x27`
   (`0x2a0c176`, `0x2a0c1ed`). RE-011-i3922-receipt-block-read shows that the inner future
   returns that Err when the block reader `0x2698f40` finds no readable block at the height.
2. `eth_getBlockByNumber` (observation). `0x2a24880` reads the head through `0x2a06710`
   (`0x2a24a70`, from `0x3d8` of the handle) into the materializer state `+0x18`. The decoded
   selector goes to `+0x00`. It then awaits `0x2a0b330` (`0x2a24ac8`). The materializer calls
   `0x2a0bf50` (`0x2a0b3fa`):
   - tag 3 goes through the converter (GOT `0x64e2230` -> `0x1705060`, `0x2a0b506`), and the result
     becomes tag 3 (`0x2a0b50c`);
   - tag 2 becomes result tag 2 (`0x2a0b5a0`).
3. The wire reply (observation). The outer poll `0x2d058b0` maps result tag 3 to response payload
   4 (`0x2d05d2b..0x2d05d52`) and copies other tags. Then it calls `0x22d0ca0` (`0x2d05ec0`). The
   serializer `0x260aba0`:
   - sends payload 4 to the error writer `0x260cb30` (`0x260acad`);
   - otherwise writes `"result"` (`0x5f2613`), where tag 2 writes `null` (`0x459f48`, `0x260ad4c`)
     and a block goes to `0x299e250`.
4. `eth_getBlockReceipts` (observation). `0x2a238e0` reads the head (`0x2a23b66`) and resolves the
   BlockId before the read:
   - a hash goes to `0x2698b20` (`0x2a23cc0`); a result other than 1 jumps to `0x2a23f51`
     (`0x2a23cc9`), which is `Ok(None)` through the `Vec` niche `0x8000000000000000`;
   - for a number, the table `0x6014b4` sends latest, finalized and safe to the head, earliest to 0
     (`0x2a23c5e`), pending to `0x2a23f51`, and the number to itself.

   The read is always `Number(h)`: `movq $0x5, 0xe8(%rbx)` (`0x2a23d1d`), then `0x2a0bf50`
   (`0x2a23d76`). Tag 3 goes through the converter (`0x2a23ea8`). Inference: the converted error
   is the handler's `Err`. The 56-byte `Result<Option<Vec<_>>, RpcErr56>` shape is from
   RE-011-i3922-async-rpc-polls. The outer poll of this method is not traced here.

Six negative controls are rejected: the pending entry equals the number entry; earliest uses
the head; the Err arm compares 2; payload 3 is the error; an unknown receipts hash reads; and
receipts pending reads.

So on #115, a height with no readable block replies error -32603 `invalid block height: <height>`
(the converter vectors of RE-011-i3922-receipt-block-read), for heights below or above the
head. It does not reply `null`. `pending` replies `null` in both methods. `eth_getBlockReceipts`
with an unknown block hash replies `null`.

## Implementation and comparison

`src/evm-rpc/src/handlers.rs`:
- New `InMemoryEvmRpcBackend::read_block_115(BlockSelector)`. Pending returns `Ok(None)`.
  Other selectors read their height with no head comparison, and a missing block returns
  `invalid_block_height`.
- `eth_getBlockByNumber` uses it. Before, a missing block replied `null`.
- `eth_getBlockReceipts` resolves the BlockId as `0x2a238e0` does. An unknown hash replies `null`
  (before, -32602 `unknown block hash`). `pending` replies `null` (before, the head's receipts).
  A missing height replies -32603 (before, `null`).
- `tests/handlers_and_routing.rs` `block_number_archive_routes`: `0xffffffffffffffff` now
  expects the error. It expected `null` before, an assumption not grounded in #115.

`src/hl-node/src/http_server.rs`: `eth_getBlockByNumber` replies -32603 for a height without a
local block and `null` for `pending`. Before, it replied `null` for a missing height, and pending
read the head. `tests/offline_server_and_state_api.rs` now expects the error for `0x99` and
`null` for `PENDING`.

New test `src/evm-rpc/tests/block_number_missing_115.rs` (5 tests):
- It replays the four reader-error-0 vectors through both methods (with `false` and `true` for
  `eth_getBlockByNumber`). The heights lie below and above a stored head.
- It checks one height above the head, earliest without block 0, and latest/safe/finalized.
- It checks that pending is `null`, and receipts by an unknown and a known hash.

Mutation controls (`rust_mutations.py`), 5 of 5 detected: `null` for a missing block, a head
comparison, pending read as latest, an unknown hash as an error, and the message `block not found`.

## Results and limitations

- 90 static checks (6 negative controls), 5 converter vectors and 3 target mutations (reused),
  5 Rust tests, 5 of 5 Rust mutations. The evm-rpc and hl-node suites pass.
- Not interpreted:
  - the head value `0x2a06710` returns for an empty store;
  - BlockId tag 2 in `eth_getBlockReceipts` (`0x2a23c42`, it takes the head);
  - the outer poll and serializer of `eth_getBlockReceipts`;
  - `eth_getBlockByHash` for a known hash whose block is missing. Its materializer is the same,
    so -32603 is expected, but that is not checked;
  - the siblings `0x2a0b970`, `0x2a0c2d0` and `0x2a0c920`. They also await `0x2a0bf50` and
    compare tag 3, and two of them call the converter. The Rust store still replies `null` for
    those methods.
- hl-node's local block digest is not an EVM block. Only the missing and pending replies change
  there.
- No progress gate is requested.

Next question: do `eth_getBlockTransactionCountByNumber` (`0x2a29310` -> `0x2a0c2d0`),
`eth_getSystemTxsByBlockNumber` (`0x2a288e0` -> `0x2a0b970`) and
`eth_getTransactionByBlockNumberAndIndex` (`0x2a29d30` -> `0x2a0c920`) reply the same -32603 for
a missing height?
