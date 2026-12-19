# RE-011 · #3922 · eth_getLogs scan: matching, order, response budget and timeout

- Component ID: `evm-rpc`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none. The alloy `Filter`/`Log` and jsonrpsee
  `ErrorObject` names label layouts observed below; no source is copied.
- Claim status: observation for the decisions, constants and messages below (interpreted
  target code); inference where marked.
- Scope included and excluded: the `eth_getLogs` poll `0x2a2cb70` (FDE
  `0x2a2cb70..0x2a2f0c7`) from the scan start at `0x2a2d637` to its return, the per-block
  collector `0x16bffa0`, the log predicate `0x1450ad0` and the set lookups. The admission
  before `0x2a2d637` is RE-011-i3922-get-logs-limits. Excluded: the archive read `0x2a0acc0`
  (RE-011-i3922-store-range; hooked here), the transaction-hash accessor `0x1756f50`, the
  JSON serialization of the returned `Vec<Log>`, and a database error (tag `0x27`) payload.

Question: after admission, which logs does #115 return, in what order and with which fields,
and what ends the scan early?

## Evidence

- Change types: non-ui
- Proof of change: `scan_vectors.jsonl` holds 34 interpreted polls; `src/evm-rpc` replays the
  27 that the in-memory store can express (`tests/get_logs_scan_115.rs`). Before this change
  the Rust handler disagreed on the response budget, `toBlock: earliest`, a `blockHash` whose
  block has another hash, a missing block, logs with five topics and the result order; each is
  restored as a mutation in `rust_mutations.py` and fails the replay.
- Runtime logs: [offline.log](offline.log). No target execution.
- Test results: Python 3.12.3, capstone 5.0.7, rustc/cargo 1.95.0. `verify.py`: 43 static
  checks, the 34 vectors, the same 34 under other hash seeds, and five one-byte target
  mutations (each changes 1 to 4 rows).

```sh
d=research/work-items/RE-011-i3922-get-logs-scan
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
python3 -B "$d/rust_mutations.py"   # optional, rebuilds the replay nine times
```

## Static observations

All addresses are virtual addresses in the pinned ELF.

1. Scan setup (`0x2a2d637..0x2a2d74a`). The clock `0x5c842e0` is read into state `+0x730`;
   the result `Vec` starts empty at `+0x5b0`; `+0x5c8 = 0x100000` (1,048,576) is the
   response budget; `0x1452d50` turns the address set into a `Vec` of 256-byte blooms
   (`+0x5d0`) and `0x1452780` the four topic sets into a `Vec` of bloom `Vec`s (`+0x5e8`).
   Bloom bits come from keccak-asm (`0x633a380` absorb, `0x633a460` squeeze via `0x144f960`).
2. Chunks. `+0x600 = 4` with the range at `+0x608`/`+0x610` is `(from..=to).step_by(5)`; each
   chunk is `[start, min(start + 4, to)]` (`addq $4` at `0x2a2dbb5`, saturating) and is read by
   `0x2a0acc0` (state `+0x628`). `0x29` from the read returns Pending; any other tag than
   `0x28` ends the request with that tag (the read returns 9 when it gets fewer rows than
   asked, RE-011-i3922-store-range, which converts to -32602 `invalid block range`).
3. Timeout (only with a permit). When the permit poll returned `0x28`, its pointer, count and
   a double go to `+0x598`, `+0x5a0`, `+0x5a8`. Before every chunk the poll computes
   `now - start` (`0x5c84210`) as seconds plus nanoseconds / 1e9 (`0x458d50`) and, when it is
   not below the double, returns tag `0x1a` with `Duration::from_secs_f64(double)`
   (`0x2a2e61b`, GOT `0x64e0f70 -> 0x15ed960`). A NaN double never times out (`jb` on
   unordered). Spans of 4 or less take no permit and are never timed.
4. Rows are `0x3e0` bytes; a row whose first word is 2 ends the chunk (`0x2a2ddc7`).
   Prefilter: the header bloom (row `+0x100..+0x200`) must contain one address bloom when
   there are addresses (`0x2a2df40` loop: `addr & ~header == 0`) and, for each non-empty topic
   position, one of its blooms (`0x2a2e1bd`); otherwise the block is skipped without reading
   receipts. The receipts `Vec` is row `+0x378`.
5. Collector `0x16bffa0` (GOT `0x64e21c8`; args: result `Vec`, `&budget`, `&Filter`, block,
   receipts pointer and length, `removed = false`). Block level: a `blockHash` filter must
   equal the row hash (`+0x309`, `0x16c004f`); otherwise a `fromBlock` number must be at most
   the block number (`+0x220`), a `toBlock` number at least it, and `toBlock: earliest`
   (`cmpq $3` at `0x16c006e`) returns no logs. Per receipt (stride `0x28`) and log (stride
   `0x50`): a log index counts every log of the block, matching or not (saturating at
   `u64::MAX`); the predicate `0x1450ad0` decides; the cost
   `256 + 2 * data.len() + 66 * topics.len()` (saturating, `0x16c016e..0x16c01a9`) is
   subtracted from the budget, and a negative result builds jsonrpsee error -32008
   `Response is too big` (`0x16c048f`, `.rodata` `0x47c3cd`) with data
   `format!("Exceeded max limit of {}", 1048576)` (`0x448d8a`, `0x4595c8`), tag `0x24`.
   The transaction hash comes from transaction `i` of the block when `i` is below the
   transaction count (`+0x340`), otherwise it is absent. The pushed `Log` (`0xd8` bytes) holds
   block number, block timestamp (`+0x238`), transaction index, log index, topics, data,
   address, block hash, transaction hash and `removed`.
6. Predicate `0x1450ad0`: a non-empty address set must contain the address (`0x1452520`); each
   of the four topic positions (`+0x70`, `+0xb8`, `+0x100`, `+0x148`) that is non-empty must
   contain the topic at that position (`0x1452650`), and a log too short for a non-empty
   position fails. After four positions it returns `cursor == end` (`0x1450bf3`), so a log
   with more than four topics never matches (not reachable with EVM `LOG0..LOG4`).
7. Success returns out tag 3 with the `Vec<Log>`; the permit is released through
   `0x5ce5310` with its count before the Arc is dropped (`0x2a2e8f3`).

## Interpreted vectors

`scan.py` polls from state 0 with `tools/x86_115.py`; the filter carries real hashbrown sets
(per-key hashes are taken from the target lookup at `0x1452590`/`0x14526c0`). Target code
runs for everything listed in Scope plus the admission, the bloom builders with keccak-asm,
`Timespec::sub`, `Duration::from_secs_f64`, `Vec` growth, `0x17024e0`, `format_inner` and the
converters `0x1705060`/`0x5bdbf30`. Hooks: allocator, memcpy, memset (keccak padding), the
admission hooks of the limits packet, the clock, the archive read (rows from the vector), the
transaction-hash accessor, the semaphore release, a synthetic `Bytes` vtable and drop glue.
One instruction, `cvtsi2sdl 0x240(%rsp)` at `0x2a2db60`, is converted by the harness because
`x86_115` refuses 32-bit integer sources by design.

| Input | #115 result |
| --- | --- |
| no address or topic filter | every log, block then receipt then log order |
| address `{1}`, `{1,3}`, `{9}` | only those addresses; log indexes keep counting skipped logs |
| topics `[[1]]`, `[null,[2]]`, `[[1,3]]`, `[null,null,null,[6]]` | positional, OR within a position, `null` is a wildcard |
| topic position beyond the log's topics | no match |
| five-topic log, no filter | not returned (four-topic log in the same block is) |
| header bloom zero, address filter | block skipped even though its receipts match |
| header bloom zero, no filter | block not skipped |
| receipt index beyond the block's transactions | `transactionHash` absent |
| range reaching a block the archive lacks | -32602 `invalid block range` |
| archive read pending | Pending |
| a terminating row (first word 2) | rest of that chunk ignored |
| `blockHash` whose row hash differs | `[]` |
| `fromBlock`/`toBlock` `earliest` | `[]` although block 0 has logs |
| span 12 with a permit | chunks `[200,204] [205,209] [210,212]`, permit released with its count |
| permit double 2.5, clock 1.0 then 2.5 | -32000 `execution aborted (timeout = 2.5s)` after one chunk |
| clock 2.499 | completes; double 0 gives `timeout = 0ns` before any chunk |
| one log costing exactly 1,048,576 | returned |
| cost 1,048,578 (one log, two logs, two topics, two blocks) | -32008 `Response is too big`, data `"Exceeded max limit of 1048576"` |
| a large log that does not match | costs nothing |

Controls (`scan.py --check`): every vector again with different per-set and global hash
seeds (34 of 34 equal); target mutations budget `0x100000 -> 0xffc00` (2 rows change), step
5 -> 4 (4), per-log 256 -> 255 (1), per-topic 66 -> 65 (1), earliest tag 3 -> 4 (1).
`verify.py` also reports executed instructions: collector 269 of 318, predicate 83 of 83,
address lookup 71 of 82, topic lookup 72 of 83 (the misses are allocation failure, unwind and
multi-group probe paths).

## Implementation and comparison

- `src/evm-rpc/src/handlers.rs`: `scan_logs` (chunks of `LOG_SCAN_CHUNK = 5`, a missing block
  in a chunk is `invalid block range`, `blockHash` compared with the stored block hash,
  `toBlock: earliest` returns nothing, block and log-index order), `log_matches`,
  `log_response_cost`, `LOG_RESPONSE_BUDGET`, `OVERSIZED_RESPONSE_CODE`/`_MESSAGE`;
  `RpcError` gains an optional raw-JSON `data` member written into the error object. The
  filter permit is now released on every path after it is taken.
- `src/evm-rpc/tests/get_logs_scan_115.rs` replays 27 vectors (the store holds the logs out
  of order). Not expressible in the in-memory store: header blooms, the terminating row, a
  pending read, the permit time budget and a receipt without a transaction (7 vectors).
- `src/evm-rpc/tests/get_logs_limits_115.rs`: its archive now holds the blocks its ranges
  reach, since the scan reads them; the 47 replayed rows are unchanged.
- `tools/x86_115.py`: `shld r/m, r, cl` (0F A5), `shl/shr/sar/rol/ror r/m8, cl` (D2) and
  `cmpxchg r/m8, r8` (0F B0) did not decode. Blockers: the foldhash write `0x1452107`, the
  bloom bit set `0x144fae4` and the semaphore release lock `0x2a2e8de`. The executor already
  had the semantics. `tools/re003_x86_115_check.py` has three new probes for them (63 tests
  pass).

## Results and limitations

- 34 interpreted vectors; 27 replayed in Rust with 0 differences. No byte window or progress
  gate is claimed; `behavior` and `identity` are unchanged.
- Unknown: the JSON field set of the serialized `Log` (the struct holds `blockTimestamp` and
  `removed`, which `format_log_json` does not write; the serializer was not interpreted), the
  code of a database error (tag `0x27`), how the permit double is chosen (RE-011-i3922-permit-wait
  calls it a saved double from `0x29cc120`), and the internals of the range charge `0x2502740`.
- `src/hl-node` still serves no stored logs.

Next question: interpret the serializer of the `0xd8` `Log` (the response bytes of
`eth_getLogs`) so the field set and order are checked against #115.
