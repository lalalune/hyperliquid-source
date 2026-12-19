# RE-011 · #3922 · eth_getLogs reply JSON: the `Vec<Log>` and `Log` writers

- Component ID: `evm-rpc`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none. The alloy `Log` and jsonrpsee `BoundedWriter`
  names label layouts and behaviour observed below; no source is copied.
- Claim status: observation for the key set, key order, omission rule, encodings and call
  edges below (interpreted target code); inference where marked.
- Scope included and excluded: the sequence writer `0x25bd2a0` (FDE `0x25bd2a0..0x25bd375`),
  the Log writer `0x299e070` (FDE `0x299e070..0x299e249`), their field writers and the bounded
  buffer write `0x22f2f70`. Excluded: the jsonrpsee envelope around the result (`0x22d34a0`,
  `0x260bd60`), what jsonrpsee does when the bounded buffer refuses a write, and the other
  fields of a receipt. The field writers (`0x258ff40`, `0x2594ab0`, `0x25a84b0`, `0x25ac080`,
  `0x25a2fc0`, `0x25b8b70`) are upstream serde/alloy code; they are interpreted, not claimed.

Question: which JSON does #115 write for the `Vec<Log>` the `eth_getLogs` scan returns
(RE-011-i3922-get-logs-scan), and does the receipt `logs` member use the same writer?

## Evidence

- Change types: non-ui
- Proof of change: `log_json_vectors.jsonl` holds 16 interpreted runs of `0x25bd2a0`;
  `src/evm-rpc` replays the 14 that `RpcLog` can express byte for byte
  (`tests/log_json_115.rs`). Before this change `format_log_json` had another key order
  (`blockNumber`, `transactionHash`, `transactionIndex`, `blockHash`, `logIndex`), no
  `blockTimestamp` and no `removed`, so all 14 replayed rows differed. `get_logs_scan_115`
  now also compares `blockTimestamp` and `removed` for its 27 replayed scan vectors.
  `rust_mutations.py` restores six divergences; each fails the replay.
- Runtime logs: [offline.log](offline.log). No target execution.
- Test results: Python 3.12.3, rustc/cargo 1.95.0, llvm-objdump (for the field-offset check). `verify.py`: 65 static
  checks, the 16 vectors, four one-byte target mutations (each changes 1 to 14 rows) and the
  instruction coverage of both writers.

```sh
d=research/work-items/RE-011-i3922-log-json
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
python3 -B "$d/rust_mutations.py"   # optional, rebuilds the replay seven times
```

## Static observations

All addresses are virtual addresses in the pinned ELF.

1. Call edges. The `eth_getLogs` request poll `0x2d06f90` calls `0x22d34a0` at `0x2d07a3f`;
   `0x22d34a0` calls `0x260bd60` at `0x22d362e`, which calls the sequence writer `0x25bd2a0`
   at `0x260bf16`. The receipt writer `0x299db20` calls the inner receipt writer `0x298a370`
   at `0x299dcf7`; that passes the key `logs` (`.rodata` `0x459e60`) to `0x262d5c0` at
   `0x298a45d`, which tail-jumps to `0x25bd2a0` at `0x262d653`. Receipt logs and
   `eth_getLogs` results therefore share one `Log` writer.
2. Sequence writer `0x25bd2a0` (args: element pointer, count, serializer): writes `[`
   (`0x5f1452`), the first element, then `,` (`0x5f1454`) before each later element (stride
   `imulq $0xd8` at `0x25bd2e3`), then `]` (`0x5f1456`). An error from any write returns at once.
3. Log writer `0x299e070`: `{` (`0x60170a`), then ten keys through serde's map writer, each
   with its length immediate and the field pointer it passes:

   | key (`.rodata`) | field | writer |
   | --- | --- | --- |
   | `address` (`0x601990`) | `+0x78` (20 bytes) | `0x25a84b0` |
   | `topics` (`0x5eabad`) | `+0x40` `Vec<B256>` | `0x25ac080` |
   | `data` (`0x45a158`) | `+0x58` `Bytes` | `0x25a2fc0` |
   | `blockHash` (`0x601d56`) | `+0x90` `Option<B256>` | `0x2594ab0` |
   | `blockNumber` (`0x601d5f`) | `+0x00` `Option<u64>` | `0x258ff40` |
   | `blockTimestamp` (`0x601da8`) | `+0x10` `Option<u64>`, written only when the tag is not 0 (`cmpq $0, 0x10(%rbx)` at `0x299e153`) | `0x258ff40` |
   | `transactionHash` (`0x601d47`) | `+0xb1` `Option<B256>` | `0x2594ab0` |
   | `transactionIndex` (`0x451910`) | `+0x20` `Option<u64>` | `0x258ff40` |
   | `logIndex` (`0x459878`) | `+0x30` `Option<u64>` | `0x258ff40` |
   | `removed` (`0x601db6`) | `+0xd2` `bool` | `0x25b8b70` |

   then `}` through `0x2a1a0b0`. The offsets equal the `0xd8`-byte `Log` that the collector
   `0x16bffa0` pushes (RE-011-i3922-get-logs-scan, observation 5).
4. Buffer write `0x22f2f70`: the serializer is one word holding the writer; the writer is
   `{cap +0x00, ptr +0x08, len +0x10, max_len +0x18}`. When `len + n > max_len` it builds an
   I/O error with the message `Memory capacity exceeded` (`0x6447ec`) and returns it; otherwise
   it copies through `memcpy` (growing the `Vec` when `cap - len < n`). Inference: this is
   jsonrpsee's `BoundedWriter`, which bounds the serialized reply.

## Interpreted vectors

`logjson.py` lays out the `Log` elements and runs `0x25bd2a0` with `tools/x86_115.py`. Target
code runs for both writers, every field writer, the hex and quantity encoders and the buffer
write; hooks serve only jemalloc and memcpy. Coverage: 54 of 62 instructions of `0x25bd2a0`
and 103 of 108 of `0x299e070` (the unexecuted instructions are error-return paths).

| Input | #115 output |
| --- | --- |
| empty `Vec` | `[]` |
| full log | `{"address":…,"topics":[…],"data":"0x00ff10ab","blockHash":…,"blockNumber":"0x64","blockTimestamp":"0x6553f100","transactionHash":…,"transactionIndex":"0x1","logIndex":"0x2","removed":false}` |
| `blockTimestamp` None | key omitted; `Some(0)` gives `"0x0"` |
| `transactionHash` None | `"transactionHash":null` |
| every `Option` None | `blockHash`, `blockNumber`, `transactionHash`, `transactionIndex`, `logIndex` are `null`, `blockTimestamp` omitted |
| quantities 0, 0xf, 0x10, 0x100, `u64::MAX` | `"0x0"`, `"0xf"`, `"0x10"`, `"0x100"`, `"0xffffffffffffffff"` (minimal lowercase) |
| no topics, empty data | `"topics":[]`, `"data":"0x"` |
| address `00 0a…0a ff ab…ab` | `"0x000a0a0a0a0a0a0a0a0affababababababababab"` (lowercase, leading zero byte kept) |
| `removed` true | `"removed":true` |
| two and three logs | elements joined by `,` with no spaces |
| `max_len` 40 | the writer returns an error after `[{"address":"` |

Mutation controls (target bytes patched in the interpreter only): the `blockTimestamp` test
reading `+0x00` changes 1 row, the `logIndex` key length 8→7 changes 14, `removed` read from
`+0xd1` changes 11, `transactionIndex` reading `+0x30` changes 11.

## Rust

`format_log_json` (now public) writes the #115 key set and order: `blockTimestamp` only when
present, `transactionHash` `null` when absent, `removed`. `RpcLog` gains `block_timestamp:
Option<u64>` and `removed: bool`, and `tx_hash` becomes `Option<[u8; 32]>`. The `eth_getLogs`
scan returns owned logs carrying the block's header timestamp and `removed: false`, as the
collector `0x16bffa0` writes them (row `+0x238`; that this row word is the header timestamp is
an inference from the alloy layout, the copy itself is observed). Receipts use the same
`format_log_json`.

## Not established

- The `blockTimestamp` of logs inside `eth_getTransactionReceipt` and `eth_getBlockReceipts`:
  the writer is shared, but who fills `+0x10` on the receipt path is not interpreted; the
  Rust store keeps whatever the stored log carries (omitted when `None`).
- What jsonrpsee replies when `0x22f2f70` refuses a write (reply size limit).
- The `null` forms of `blockHash`, `blockNumber`, `transactionIndex` and `logIndex` are
  observed in the writer but `RpcLog` keeps them non-optional, because the `eth_getLogs`
  collector always sets them; the `all-options-none` vector is not replayed.

Next question: does the receipt path (`0x298a370` and the receipt builders that feed it) set
`Log +0x10`, so that receipt logs carry `blockTimestamp` too?
