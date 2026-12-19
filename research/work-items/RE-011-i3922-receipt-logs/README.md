# RE-011 · #3922 · Receipt replies: logs (`blockTimestamp`, `logIndex`) and the full key set

- Component ID: `evm-rpc`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none. The reth/alloy names (`TransactionMeta`, `Log`,
  `utils.rs`) label layouts and behaviour observed below; no source is copied.
- Claim status: observation for the call edges, the log map's field stores and the interpreted
  vectors; inference for the field labels of the inputs (marked).
- Scope included and excluded: the receipt assembler `0x171f7e0` (FDE `0x171f7e0..0x171fb30`),
  the builder `0x16c1830` (`..0x16c33e5`) as far as the vectors run it (legacy calls and
  creations, EIP-1559 calls), the receipt log map `0x17177d0` (`..0x1717aeb`) and the receipt
  writer `0x299db20` (`..0x299def3`). Excluded: EIP-2930, EIP-4844 (blob fields) and EIP-7702
  transactions, `root` receipts, the signer recovery `0x1756b90` (hooked), and the reply when the
  log-count sum overflows (a panic in #115). Byte matching of `0x171f7e0` belongs to
  RE-002-i11388-receipt-assembler; this packet interprets behaviour and claims no window.

Question (left open by RE-011-i3922-log-json): the `Log` writer `0x299e070` writes
`blockTimestamp` only when `Log +0x10` is set. Does the receipt path set it, and where do the
other locator fields and `logIndex` of receipt logs come from? Which keys does the receipt
reply carry?

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, rustc/cargo 1.95.0, LLVM 18.1.3
`llvm-objdump`. Nothing is executed; `tools/x86_115.py` interprets the pinned bytes.

```sh
d=research/work-items/RE-011-i3922-receipt-logs
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py"                 # 52 static checks, vectors, mutations, coverage
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
    --manifest-path src/evm-rpc/Cargo.toml --test receipt_logs_115
python3 -B "$d/rust_mutations.py"         # optional: ten Rust mutations, each must fail the replay
```

## Evidence

- Change types: non-ui
- Runtime logs: [offline.log](offline.log) (tool versions, digests, verifier output, the Rust
  replay and the Rust mutation results). No target execution.
- Test results: `verify.py` 52 static checks; 18 vectors / 20 receipts equal to
  [receipt_vectors.jsonl](receipt_vectors.jsonl); five one-byte target mutations change 10, 10,
  5, 4 and 3 of 18 rows; `receipt_logs_115` replays the `logs` member and `gasUsed` of 19
  receipts through the Rust functions and 19 whole replies (18 `eth_getTransactionReceipt`, one
  `eth_getBlockReceipts`) byte for byte through `EvmRpcServer`; ten Rust mutations each fail it.
- Proof of change: before this change the Rust receipt reply wrote each stored log as stored
  (no `blockTimestamp` unless stored, stored `logIndex`, stored `gasUsed`) and had no `type`,
  `logsBloom`, `effectiveGasPrice`, `from`, `to` or `contractAddress`.

### Static observations (ELF virtual addresses)

1. Call edges. Both receipt methods reach the same assembler through RELATIVE slot
   `0x64e2248` (= `0x171f7e0`): `call *0x64e2248` at `0x2a27cf5` in the
   `eth_getTransactionReceipt` poll `0x2a26d40`, and at `0x294d1dd` in the
   `eth_getBlockReceipts` per-transaction mapper `0x294cfc0`. The assembler calls the builder
   `0x16c1830` at `0x171fa7a`; the builder calls the log map `0x17177d0` at `0x16c2ea9`. The
   replies reach the receipt writer `0x299db20` from `0x260a93c` (transaction) and
   `0x260b778`/`0x260b7d0` (block).
2. Assembler `0x171f7e0`. It walks at most `index` (metadata `+0x40`) 40-byte rows of the
   block's receipts, adding each row's log count (`+0x10`) with `add`/`jb` at `0x171f960`
   (overflow: Location `0x640eb38`, `z_forks/reth-rpc-eth-types/src/utils.rs:19:13`) and
   keeping the last visited row's cumulative gas (`+0x18`). It stores the gas used (selected
   cumulative minus that value, borrow clamped to 0) at builder input `+0xc0` (`0x171f9fb`) and
   the sum, the first log index, at `+0xc8` (`0x171fa03`). (Also in RE-002-i11388 and
   RE-011-evm-receipt-selection-115; re-derived here.)
3. Builder `0x16c1830` hands the log map a closure of six pointers at `rsp+0x2c0`
   (`0x16c2e51..0x16c2ea1`): `w0` the counter (`0x440`, from `%r9` = input `+0xc8`), `w1` the
   transaction hash copy (`0x210`, input `+0x20`), `w2` the transaction index (`0x230`, `%r15` =
   input `+0x40`), `w3` the block hash copy (`0x238`, input `+0x48`), `w4` the block number
   (`0x258`, input `+0x68`) and `w5` the block timestamp (`0x260`, input `+0x70`). Number and
   timestamp are one 16-byte copy (`0x16c18af`/`0x16c2e3f`).
4. Log map `0x17177d0` turns each 0x50-byte primitive log into a 0xd8-byte `Log`
   (`addq $0xd8` at `0x1717a4d`): `+0x00` tag 1, `*w4`; `+0x10` tag 1, `*w5`
   (`movq $1, 0x10(%rax)` at `0x1717996`); `+0x20` tag 1, `*w2`; `+0x30` tag 1, the counter;
   `+0x40..+0x90` the primitive log; `+0x90` tag 1 and `*w3`; `+0xb1` tag 1 and `*w1`;
   `+0xd2` = 0 (`0x1717a43`). The counter is read, then replaced by `counter + 1`, or `u64::MAX`
   when that wraps (`inc`/`cmove` at `0x1717945`).

So every receipt log carries `blockTimestamp` (the block timestamp of the transaction
metadata), `removed: false`, and `logIndex` = first log index + position, saturating.

Input labels (inference from consumers): metadata `+0x20` transaction hash, `+0x40` index,
`+0x48` block hash, `+0x68` number, `+0x70` timestamp, as reth's `TransactionMeta` would be laid
out; the vectors give them distinct values, so the JSON shows which value lands in which key.

### Interpreted vectors

[receipt.py](receipt.py) lays out a legacy call transaction, its metadata and the block's rows,
runs `0x171f7e0` (target code for the assembler, builder, log map and bloom accrual
`0x144f630`, keccak included), then `0x299db20` over the bounded reply buffer (target code for
every field writer; the creation address is keccak-256 in target code, `0x633a380`/`0x633a460`).
Hooks: jemalloc, memcpy, memset, the signer recovery (returns the sender) and panic entries.
One instruction is adjusted: for nonce 0 the `bsr` at `0x16c2b78` has an undefined destination;
it is unused on that path (`0x16c2b89` picks 0x17 below 0x80, `0x16c2bed` stores 0x80 for 0), so
the vectors leave it unchanged (`BSR_NONCE` in `receipt.py`). Coverage: 96 of 204 instructions of
`0x171f7e0` (the rest is the signer-error and unwind paths), 149 of 165 of `0x17177d0`, 368 of
1401 of `0x16c1830`.

Transaction envelope offsets (inference from the builder's tables): tag at `+0x00`; legacy gas
price `+0x40`, nonce `+0x70`, `to` flag/address `+0x80`/`+0x81`; EIP-1559 max fee `+0x50`,
priority fee `+0x60`, nonce `+0x78`, `to` `+0xa0`/`+0xa1` (jump tables `0x47c428`, `0x47c43c`,
nonce table `0x47ca98`).

| Vector | #115 result |
| --- | --- |
| first transaction, two logs | `logIndex` 0x0, 0x1; `gasUsed` = cumulative |
| index 2 after rows with 3 and 1 logs | `logIndex` 0x4, 0x5; `gasUsed` 65000 − 48000 = 0x4268 |
| no logs | `"logs":[]`, zero bloom |
| timestamp 0 | `"blockTimestamp":"0x0"` (present) |
| number and timestamp `u64::MAX` | both `0xffffffffffffffff` |
| failed status | `"status":"0x0"`, logs still carry every locator field |
| selected cumulative below the prior row | `"gasUsed":"0x0"` |
| first log index `u64::MAX − 1`, three logs | `0xfffffffffffffffe`, `0xffffffffffffffff`, `0xffffffffffffffff` |
| earlier log counts `u64::MAX` and 1 | panic `add-overflow` (`utils.rs:19:13`) before any output |
| three transactions of one block | `logIndex` 0x0; none; 0x1, 0x2 |
| legacy creation, nonce 7 / 0 / 0x1234 | `"to":null`, `contractAddress` = keccak(rlp([sender, nonce]))[12..] (`0xa4608f2c…b48b`, `0x110b633b…a361`, `0x9ce8c63d…c36d`) |
| legacy gas price `u64::MAX` | `"effectiveGasPrice":"0xffffffffffffffff"` |
| EIP-1559 max fee 100, tip 3, base fee 10 | `"type":"0x2"`, `effectiveGasPrice` 0xd (base + tip) |
| max fee 12, tip 5, base fee 10 | 0xc (capped by the max fee) |
| max fee 7, tip 5, base fee 10 | 0x7 (max fee below base fee) |
| max fee 100, tip 3, no base fee | 0x64 (max fee) |

Every reply has the keys `type`, `status`, `cumulativeGasUsed`, `logs`, `logsBloom`,
`transactionHash`, `transactionIndex`, `blockHash`, `blockNumber`, `gasUsed`,
`effectiveGasPrice`, `from`, `to`, `contractAddress` in this order. Statically, the writer
places `blobGasUsed` (`0x299de07`) and `blobGasPrice` (`0x299de37`, skipped when absent at
`0x299de29`) between `effectiveGasPrice` and `from`; no vector reaches them.

Target mutations (interpreter only): timestamp tag `1→0` changes 10 rows, `removed` `0→1`
changes 10, the log-count sum reading `+0x18` changes 5, `cmove→cmovne` changes 4, the creation
RLP sender header `0x94→0x95` changes 3.

## Implementation and comparison

`src/evm-rpc/src/handlers.rs`: `receipt_prefix` (the assembler's walk: last visited cumulative
gas and the checked log-count sum, `None` on overflow), `receipt_rpc_logs` (the log map), and
`InMemoryEvmRpcBackend::receipt_reply`, used by `eth_getTransactionReceipt` and
`eth_getBlockReceipts`. With the receipt's block stored (same number and hash) the reply's logs
get the block's locator, `blockTimestamp` = block timestamp, `removed: false` and saturating
`logIndex` from the block's earlier receipts, and `gasUsed` = cumulative minus the prior row's,
clamped at 0. Without the block the stored logs and `gasUsed` are written.

The reply now has the #115 key set and order: `RpcReceipt` gains `tx_type` (written as `type`),
`logs_bloom` computes the bloom with keccak-256 (`evm::keccak256`), `create_address` the
creation address, and `from`, `to` and `effectiveGasPrice` come from the stored transaction.
Assumptions, not observed: the stored transaction price is the effective price (this store keeps
no EIP-1559 fee fields; the #115 rule is recorded in the vectors), a receipt without its stored
transaction is absent, and the overflow case replies `Internal error` (#115 panics).

`tests/receipt_logs_115.rs` compares the `logs` member and `gasUsed` of each #115 reply byte for
byte through the functions for all 19 non-panicking receipts (the panic vector must give
`None`), and the whole reply through `EvmRpcServer` for the 19 replies whose blocks can be stored
(stored logs carry wrong locators, `removed: true` and no timestamp, so the reply must rebuild
them; for the four EIP-1559 rows `effectiveGasPrice` is supplied, every other key is derived).
The Rust keccak-256 reproduces the target's bloom bits and creation addresses.
[rust_mutations.py](rust_mutations.py): keeping the stored timestamp or `removed`, wrapping
instead of saturating, starting at 0, summing every row, reversing the bloom byte order, header
0x95, nonce 0 as `0x00`, a contract address for calls and keeping the stored `gasUsed` each fail
the replay.

## Results and limitations

- Answered: receipt logs always carry `blockTimestamp` (`Some(timestamp)`), `removed: false`,
  and the locator of the transaction; `logIndex` continues the block's log count.
- Answered: the receipt reply key set and order for legacy and EIP-1559 transactions, the bloom,
  the creation address and the EIP-1559 effective price rule (`min(max_fee, base + tip)`, max
  fee without a base fee).
- Not established: EIP-2930, EIP-4844 (`blobGasUsed`, `blobGasPrice` values) and EIP-7702
  receipts; `root` receipts; EIP-1559 fee fields in the Rust store; the jsonrpsee reply after the
  overflow panic; whether the `eth_getBlockReceipts` mapper passes the same row slice (the call
  edge is observed, its arguments are not interpreted here).
- No byte window and no gate change.

Next question: what does `0x16c1830` write for EIP-4844 receipts (`blobGasUsed`, `blobGasPrice`
from the metadata's blob fields) and for EIP-2930/7702 envelopes, and which store fields does the
Rust model need to carry the EIP-1559 fee inputs?
