# RE-011-i3922-block-hash-missing: the #115 by-hash block handlers without a block

- Component ID: evm-rpc (issue #3922, block replies, missing state)
- Target release and full SHA-256: node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `fb4f397ddf`
- Claim status: observation (instruction facts); inference where marked
- Scope included: how `eth_getBlockByHash` (`0x2a23350`), `eth_getSystemTxsByBlockHash`
  (`0x2a28300`), `eth_getBlockTransactionCountByHash` (`0x2a28c80`) and
  `eth_getTransactionByBlockHashAndIndex` (`0x2a29760`) turn the hash lookup `0x2698b20` into
  their result; the return values of `0x2698b20`; which response function each outer poll
  calls; when the index of `eth_getTransactionByBlockHashAndIndex` is decoded.
- Excluded: the store side of the hash index (what `0x2698b20` reads and how its key is
  encoded); the response functions `0x22d3e70`, `0x22d84e0` and `0x22d5be0` themselves (the
  outer serializers of the count, system-transaction and transaction-by-index methods).

## Reproduce

    python3 -B research/work-items/RE-011-i3922-block-hash-missing/verify.py          # runs block-number-siblings first
    python3 -B research/work-items/RE-011-i3922-block-hash-missing/verify.py --rust   # + Rust replay and mutations

Static only (llvm-objdump, `tools/x86_115.py`). Nothing runs `hl-node`. Output: `offline.log`.

## Evidence

FDE extents: `0x2a23350..0x2a238da`, `0x2a28300..0x2a288dd`, `0x2a28c80..0x2a29310`,
`0x2a29760..0x2a29d22` (handler polls), `0x2698b20..0x2698f31` (hash lookup, Location
`0x642dc48` `evm_store.rs:452:61`), `0x2a0c920..0x2a0ced9`, and the outer polls
`0x2d04540..0x2d04ff8` / `0x2d058b0..0x2d062ec` (block by hash / number),
`0x2d03c50..0x2d04531` / `0x2d0a2e0..0x2d0ab86` (count), `0x2d0dfd0..0x2d0e8ab` /
`0x2d05000..0x2d058a6` (system transactions), `0x2d0ab90..0x2d0b587` / `0x2d07e10..0x2d087d6`
(transaction by block and index).

1. The hash lookup returns 0 or 1 (observation). `0x2698b20` has one `retq` (`0x2698ea2`) with
   `rax = rbx` and `rdx = r14` (`0x2698e8c`, `0x2698e8f`). `rbx = 1` only after a stored value
   decodes (`0x2698d68` compares the decode tag with 9, `0x2698d7d`). The other exits set
   `rbx = 0`: no entry (`0x2698c6f`), a read error (`0x2698cd5`, `0x2698ce0`), and a value that
   does not decode (the formatted error is dropped, then `0x2698e78` or `0x2698e8a`). So a
   lookup error is handled like an unknown hash.
2. Each by-hash handler reads the head through `0x2a06710` (from `0x3d8` of the handle), calls
   `0x2698b20` once and compares `rax` with 1. On 1 it stores selector tag 5 (`Number`) with the
   number from `rdx` and awaits the same function as the by-number method, once
   (observation):

   | handler | lookup | Some(n) | awaits | not 1 |
   |---|---|---|---|---|
   | `eth_getBlockByHash` `0x2a23350` | `0x2a236b5` | `0x2a236ca`, `0x2a236d5` | `0x2a0b330` (`0x2a2372a`) | result tag 2 (`0x2a236ba`, stored at `0x2a237b6`) |
   | `eth_getSystemTxsByBlockHash` `0x2a28300` | `0x2a28659` | `0x2a28681`, `0x2a2868c` | `0x2a0b970` (`0x2a286da`) | `Vec` niche `0x8000000000000000` with Ok 3 (`0x2a286fc`, `0x2a28706`) |
   | `eth_getBlockTransactionCountByHash` `0x2a28c80` | `0x2a28f9f` | `0x2a28fc7`, `0x2a28fd2` | `0x2a0c2d0` (`0x2a2901c`) | byte `0x28` with zero payload (`0x2a29042`, `0x2a29045`) |
   | `eth_getTransactionByBlockHashAndIndex` `0x2a29760` | `0x2a29ad1` | `0x2a29afb`, `0x2a29b06` | `0x2a0c920` (`0x2a29b57`) | `(2, 0)` (`0x2a29b92`, `0x2a29b98`) |

   Each "not 1" value is the one the by-number path builds for `pending`
   (RE-011-i3922-block-number-missing and -siblings: `0x2a0b5a0`, `0x2a0bbe3`/`0x2a0bde7`,
   `0x2a0c546`/`0x2a0c549`, and `0x2a0cb94`/`0x2a0cba0` here). The awaited functions call
   `0x2a0bf50` with `Number(n)`, which reads height `n` with no head comparison and returns store
   error `0x27` when no block can be read there. The count handler sends any byte other than
   `0x28` to the converter (`0x2a2913d`, GOT `0x64e2230` -> `0x1705060` at `0x2a29202`); the other
   three convert inside the awaited function (RE-011-i3922-block-number-siblings).
3. The outer polls (observation). Each creates its handler from a vtable whose `+0x18` slot is
   the handler (`0x6445618` -> `0x2a23350`, `0x6445730` -> `0x2a28300`, `0x64457a0` ->
   `0x2a28c80`, `0x6445810` -> `0x2a29760`, and the by-number twins). Each by-hash poll calls
   the same response function as its by-number twin: `0x22d0ca0` (block), `0x22d3e70` (count),
   `0x22d84e0` (system transactions), `0x22d5be0` (transaction by block and index). The block
   pair also maps result 3 to payload 4 in the same way (`0x2d04a48..0x2d04a6f`), which the
   serializer `0x260aba0` sends to the error writer (RE-011-i3922-block-number-missing).
   `0x2d0ab90` decodes the hash (`0x2d0fc60`, `0x2d0ade3`) and the index (`0x2d10750`,
   `0x2d0ae17`) before it calls the handler (`0x2d0af16`).
4. Inference: for count, system transactions and transaction by index the converted error is the
   JSON-RPC error, as in RE-011-i3922-block-number-siblings. The three response functions are
   shared with the by-number methods but are not traced.

Six negative controls are rejected: the block None arm as tag 3; the lookup compared with 0; a
known hash read as `pending`; the count None arm as store error `0x27`; a different response
function for the block pair; and the index decoded after the handler.

So on #115, these four methods reply `null` for an unknown hash (or a failed lookup). For a
known hash whose block cannot be read at its height `n`, they reply -32603
`invalid block height: n`. That is the same reply as the by-number methods for `n`.

## Implementation and comparison

`src/evm-rpc/src/handlers.rs`:
- New `InMemoryEvmRpcBackend::block_by_hash_115(&hash)`. An unknown hash returns `Ok(None)`. A
  known hash returns `read_block_115(Number(n))`.
- The four by-hash methods use it. Before, a known hash without a stored block replied `null`.

New test `src/evm-rpc/tests/block_hash_missing_115.rs` (3 tests):
- It replays the four reader-error-0 vectors of RE-011-i3922-receipt-block-read through the four
  methods (`eth_getBlockByHash` with `false` and `true`): 20 replies. The known hash points at
  heights below and above the stored head.
- It checks that an unknown hash replies `null` and a stored block replies a result.
- It checks that a bad index is -32602 for a known hash without a block, and that an index past
  the block's transactions is `null`.

Mutation controls (`rust_mutations.py`), 7 of 7 detected:
- a known hash without a block back to `null`;
- an unknown hash as an error;
- each handler swallowing the error (4 mutations);
- the lookup before the index.

## Results and limitations

- 147 static checks (6 negative controls) after the 56 of RE-011-i3922-block-number-siblings and
  the 90 of RE-011-i3922-block-number-missing, 3 Rust tests, 7 of 7 Rust mutations. The evm-rpc
  suite passes.
- The in-memory store's hash index and blocks are filled together by `insert_block`; a known
  hash without a block happens only when they diverge (in the tests, by inserting the hash
  alone). How #115's hash index and block store can diverge is not interpreted.
- Not interpreted: the response functions `0x22d3e70`, `0x22d84e0` and `0x22d5be0`.
- No progress gate is requested.
