# RE-011-i3922-receipt-blob-gas: where #115 takes receipt `blobGasUsed` from

- Component ID: evm-rpc (issue #3922, receipt replies)
- Target release and full SHA-256: node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: rebased on origin/main `697fc96b55`
- Claim status: observation (instruction facts below); the Rust change is an integration of
  semantics interpreted earlier in RE-011-i3922-receipt-logs (27 receipt vectors)
- Scope included: the input the assembler `0x171f7e0` hands the builder `0x16c1830`, the only
  read of the blob count, and the `blobGasUsed` / `blobGasPrice` tags for every transaction tag.
  Excluded: the transaction envelope decode (who fills `+0xc0`), the reply of a handler panic.

## Reproduce

    python3 -B research/work-items/RE-011-i3922-receipt-blob-gas/verify.py          # static, 37 checks
    python3 -B research/work-items/RE-011-i3922-receipt-blob-gas/verify.py --rust   # + replays and mutations

Static only (llvm-objdump over the pinned binary and `tools/x86_115.py` FDE parsing); nothing is
executed. `--rust` runs `cargo +1.95.0 test --offline --locked` for `receipt_logs_115` and
`receipt_effective_price_115` in `src/evm-rpc`, then `rust_mutations.py`. Output: `offline.log`.

## Evidence

FDE extents: `0x171f7e0..0x171fb30` (assembler), `0x16c1830..0x16c33e5` (builder).

1. Assembler input (observation). `0x171f7e0` keeps its second argument in `%r12`
   (`0x171f7fd`), the third in `%r15` (`0x171f7fa`) and the fourth in `%rbx` (`0x171f7f7`). Before
   its only builder call (`0x171fa7a call 0x16c1830`, `%rsi = 0x20(%rsp)` at `0x171fa6a`) it fills
   that input: `+0x00..+0x78` from the third argument (`0x171fa0b..0x171fa57`, the metadata),
   `+0x78..+0xa0` from the fourth (`0x171f9b9..0x171f9d4`: `(%rbx)`, `0x10(%rbx)`, `0x20(%rbx)`,
   the 0x28-byte receipt row: logs `Vec`, cumulative gas, status and type) and `+0xa0` with the
   second argument pointer (`0x171f9f3 movq %r12, 0xc0(%rsp)`).
2. Builder reads (observation). `0x16c1830` loads `%r14 = 0xa0(%rsi)` (`0x16c1865`) and reads the
   row only as three copies (`0x16c18ce` `+0x78`, `0x16c18d2` `+0x88`, `0x16c18bf` `+0x98`) into
   its frame. The single read at `+0xc0` through `%r14` in the prologue is `0x16c1959`, reached
   only when the 16 bytes at `(%r14)` equal the constant at `0x455730` (`03` and 15 zero bytes,
   `0x16c191d..0x16c1957`). Then `shr $0x2f`/`jne 0x16c338c` (multiply-overflow panic) and
   `shl $0x11` (`0x16c196d`).
3. Tags (observation). On a tag-3 match with the zeroed blob-parameter `Option` the caller
   always passes, `0x16c19fd..0x16c1a07` stores `blobGasUsed` tag 1 (`0x30(%rsp)`) and
   `blobGasPrice` tag 0 (`0x8(%rsp)`); on every other tag `0x16c19d6`/`0x16c19df` store 0 to both
   before the jump table `0x47c428`.

Inference: `blobGasUsed` is a function of the transaction alone (its tag and blob hash count);
the receipt row the store reads carries no blob field, so a stored receipt value is never used.

## Implementation and comparison

`src/evm-rpc/src/handlers.rs`: `RpcReceipt.blob_gas_used` is removed; `RpcTransaction` gains
`blob_count: Option<u64>` (the tag-3 blob hash count, `None` for other types).
`receipt_reply` derives `blobGasUsed` from it through `receipt_blob_gas_used` for both
`eth_getTransactionReceipt` and `eth_getBlockReceipts`; a count of `2^47` or more replies
`Internal error` (-32603). That reply is an assumption: #115 panics there and the panic reply is
not interpreted (the log-count overflow uses the same assumption). Test constructors gain
`blob_count: None` and drop the receipt field.

New test `receipt_logs_115::blob_gas_used_is_derived_from_the_stored_transaction` replays the five
EIP-4844 vectors of `RE-011-i3922-receipt-logs/receipt_vectors.jsonl` (0, 1, 6, `2^47-1` blobs and
the `2^47` halt) through the store: derived `blobGasUsed` equals `count << 17` in both methods,
no `blobGasPrice`, and the same receipt without a blob count has no `blobGasUsed`. The existing
full-reply replay (`receipt_replies_follow_the_interpreted_builder`, 25 replies) now takes
`blobGasUsed` from the transaction instead of a stored value and still equals #115 byte for byte.

Mutation controls (`rust_mutations.py`, each must fail the replay): ignore the blob count, emit
`blobGasUsed` for every type, drop the overflow check, 0x10000 per blob, drop the key. All five
are detected (`offline.log`). The mutation scripts of RE-011-i3922-receipt-logs,
-receipt-effective-price, -block-receipts-mapper, -get-logs-scan, -get-logs-limits and -log-json
were rerun on the changed `handlers.rs` and still detect every mutation.
The log-json script had stopped applying on main: its `tx-hash-none-as-zero-hash` edit needs a
unique `.unwrap_or_else(|| "null".to_owned());`, and the receipt writer's `to` (round 5) added a
second one. `to` is now written with a `match` (same output), so the pinned script applies again
and detects all six of its mutations.

## Results and limitations

- 37 static checks; 8 receipt tests (5 + 3); 5/5 mutations detected.
- Unresolved: the envelope decoder that fills transaction `+0xc0`; EIP-4844 word `+0x08`
  (still unresolved, see RE-011-i3922-receipt-logs); the JSON-RPC reply to a handler panic.
- No progress gate is requested.

Next question: which store read fills the 0x378-byte block record in `0x2a238e0` / `0x2a26d40`
whose fields the receipt metadata copies.
