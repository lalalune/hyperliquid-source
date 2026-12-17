# RE-011: bind the #115 fee-history rows to the archive range scan; settle missing blocks

- Component ID: `evm-rpc` (RE-011, issue #3922, `eth_feeHistory` storage read)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes)
- Source commit / reference commit: base `4438cf6657a556d532ced94674da37723a78c610`.
  The shared interpreter `tools/x86_115.py` is unmodified; `verify.py` prints its SHA-256.
- Claim status: observation for the interpreted target outcomes of 32 stated inputs, 6 code
  controls and 89 static facts. Inference for the roles of the eleven RocksDB entry points,
  taken from their call sites, and for the reth `fee_history` correspondence. The items under
  limits are unresolved.
- Scope included: the fee-history future `0x2a1fd20..0x2a21c6d`, from its unresumed state to the
  first per-block instruction `0x2a20b22` or to its return. Also the range reader
  `0x2a0acc0..0x2a0b327`, and the blocking scan `0x2698000..0x26985cc` with its key builders and
  row projection `0x231bc30`.
- Scope excluded: the value decoder `0x26985d0` (hooked; RE-009 maps it) and tokio's task
  harness (spawn, runner and join are hooks). Also excluded: the typed lookup `0x2a06530`, the
  error conversion `0x1705060`, and selectors other than an explicit block number. The per-block
  body, reward window and tail are already interpreted by
  [block entries](../RE-011-node115-fee-history-block-entries/README.md).

## Reproduce

```sh
python3 -B research/work-items/RE-011-node115-fee-history-range-rows/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
(cd research/work-items/RE-011-node115-fee-history-range-rows && sha256sum -c MANIFEST.sha256)
```

Requirements: Python 3.12.3 (standard library plus `tools/x86_115.py`, `elf_index.py` and
`fde_extents.py`), rustc/cargo 1.95.0, Ubuntu 24.04 x86-64. The verifier authenticates the
digest and asserts the static facts. It interprets every case in about 1 s and requires
`vectors.tsv` to be byte-identical (`--write` regenerates it). It then runs the code controls and
prints per-function coverage. The node is never executed and there is no network access.
[offline.log](offline.log) and [tests.log](tests.log) hold the runs.

## Evidence

Coordinates are ELF virtual addresses. FDE ends are exclusive and re-checked.

**Row producer.** The rows that the per-block body walks with R15 (stride `0x3e0`, `0x2a20b12`)
are the scan's own buffer, unchanged:

| Stage | Observation |
| --- | --- |
| Future `0x2a1fd20` | For selector 5 the count is capped to `newest + 1` at future `+0x90` (`0x2a200cd`). The reader's state is at `+0x1d8`. It receives start `+0x2a8` (`0x2a20404`) and end `+0x2b0` (`0x2a2040b`), a pointer to the typed-lookup result copied at `+0x160` (`0x2a20368`, `0x2a20412`) and state 0 (`0x2a20419`). The reader is called at `0x2a20457`. |
| Reader `0x2a0acc0` | Location `evm_rpc/src/evm_store.rs:465:39` (`0x6444f08`). `end - start` is computed at `0x2a0ad1f`. The expected count `end - start + 1` is kept at state `+0xe0` (`0x2a0ad42`). Reversed bounds and `0..=u64::MAX` take tag 9 (`0x2a0adc4`) without spawning. Otherwise the BlockReader (prefix, `Arc`, kind) is cloned into a `0x38`-byte closure with the bounds and passed to `spawn_blocking` (`0x2a0afd5`). |
| Task runner `0x2b230d0` | Builds the scan query with no limit (`0x2b232fd`) and forward order (`0x2b23309`), calls `0x2698000` (`0x2b23327`) and stores the result as `Ok` (word 0 = 0, `0x2b2357a`/`0x2b2357c`). |
| Scan `0x2698000` | Seeks `prefix ‖ be64(start)`. Every stop branches to `0x2698439`. It stops when the iterator is invalid (`0x26981c7`), on a null key pointer (`0x2698233`) or a key shorter than the prefix (`0x2698247`), when the prefix differs (`0x2698263`), on a key above `prefix ‖ be64(end)` (`0x26982b1`), or on a null value pointer (`0x26982e4`). It skips an empty suffix (`0x26982f5`), a suffix other than 8 bytes (`0x26982fb`) and a decoder failure (tag 2, `0x2698348`). It keeps `0x3e8`-byte `(height, row)` pairs (`0x26983d3`). `0x231bc30` (called at `0x26984c4`) moves each row (`memmove` of `0x3e0` bytes from pair `+8`, `0x231bc93`/`0x231bc9e`) into an in-place vector of `0x3e0`-byte rows. |
| Reader, joined | `JoinHandle::poll` is called at `0x2a0affa`. Result 2 gives tag `0x29` (`0x2a0b01b`) and state 3. Result 1 goes through `join_error` `0x29b0880` to tag `0x27`. Result 0 compares the row count with `+0xe0` (`0x2a0b0ec`). Equal gives tag `0x28` (`0x2a0b0f5`) with `(cap, ptr, len)`. Unequal drops every row (`0x230e6e0`), frees `cap * 0x3e0` (`0x2a0b132`) and gives tag 9 (`0x2a0b12a`). |
| Future, joined | On tag `0x28`, R15 = `ptr`. The count is compared again with `+0x90` (`0x2a205d0`). A mismatch (`0x2a205df`) drops the rows, frees the buffer and sets tag 9 (`0x2a206ba`). Zero rows branch to a panic (`0x2a205e8`). Otherwise R12 = R15 + `len * 0x3e0` (`0x2a205f6`) and control reaches `0x2a20b22`. Tags 9 and `0x27` leave through the error exit: the tag byte is written at `0x2a208ab` and passed to slot `0x64e2230`, which resolves to `0x1705060`. |

In every complete case the interpreted R15 equals the scan's buffer (`scan-buffer=yes` in
[vectors.tsv](vectors.tsv)). The rows equal the decoder outputs of the stored heights
`oldest..=newest`, in ascending order. Each row is one decoded stored value. Its layout is the
decoder's, the 992-byte checked archive row of
[RE-009 admission](../RE-009-node115-archive-admission/README.md). This packet does not
re-derive that layout.

**Missing blocks.** Interpreted outcomes of the future (explicit newest height):

| Case | Stored heights | Outcome |
| --- | --- | --- |
| `complete-3` | 8, 9, 10 for 3 at 10 | body, 3 rows (8, 9, 10) |
| `gap-middle`, `gap-newest`, `gap-oldest` | 8, 10 / 8, 9 / 9, 10 | tag 9; 2 rows dropped, 3968 bytes freed |
| `all-missing`, `single-missing`, `empty-store` | outside the range / none | tag 9; no rows |
| `undecodable-middle`, `long-suffix-middle` | 9 undecodable / 9 with a 9-byte suffix | tag 9 (the scan skips the row) |
| `capped-gap`, `near-genesis-gap` | 2, 3, 5, 6 for 9 at 6 / 1 for 5 at 1 | tag 9 |
| `neighbours-outside`, `other-prefix-after`, `capped-complete`, `near-genesis`, `single` | complete ranges with other keys around | body with exactly the range rows |
| `pending-then-gap` | 8, 10, first poll pending | pending (state 3), then tag 9 on the second poll |

A block that is absent, undecodable or stored under a key of the wrong length fails the whole
request with tag 9. No partial history is produced. With the explicit-number selector, a newest
height above the stored blocks takes the same path (`all-missing`): between the decoded number
and the reader call, the interpreted code reads no stored tip. The hooked typed lookup is
outside this claim. The
[request-admission packet](../RE-011-node115-fee-history-request-admission/README.md) maps tag 9
through `0x1705060` to code `-32602` with the message `invalid block range`.

The reader, polled directly, follows the same rule (`gap`, `more-rows-than-range`). A join
error and the error niche `0x8000000000000000` give tag `0x27`. The niche
`0x8000000000000001` gives `0x29`, although no real vector has that capacity. With the reader's
result supplied directly, the future's own check turns 2 or 4 rows for `n = 3` into tag 9. It
passes `0x27` through and returns pending for `0x29`.

**Code controls** (patched bytes; [offline.log](offline.log)):

| Mutation | Case | Result |
| --- | --- | --- |
| reader `jne` at `0x2a0b0f3` removed | `gap-middle` | unchanged, tag 9 (the future's check) |
| future `jne` at `0x2a205df` removed | `gap-middle` | unchanged, tag 9 (the reader's check) |
| both removed | `gap-middle` | the body runs on 2 rows (8, 10) with `n = 3` |
| both removed | `all-missing` | panic at `0x2a21841` with the target's message `is present` and Location `evm_rpc/src/reth_rpc_helpers_copied.rs:145:54` |
| suffix-length `jne` at `0x26982fb` removed | `long-suffix-middle` | the 9-byte key is read as height 9; complete |
| `jne` at `0x2698348` made `jmp` | `undecodable-middle` | the failed decode is kept as a row; complete |

Either completeness check alone yields tag 9. Together they also guard the zero-row panic. The
panic message (`0x6023c9`, 10 bytes) and Location (`0x6444ea8`) are asserted by `verify.py`.

Inference: this matches reth's `fee_history`. It returns `EthApiError::InvalidBlockRange` when
`headers.len() != block_count`, before `headers.last().expect("is present")`. The Location
names the copied helper file.

**Interpreter scope.** Target code ran in the future (395 distinct instructions), the reader
(251), the scan (236), the projection (95), the key builders `0x26990d0`/`0x2697f20`/`0x231fef0`
(41/42/71) and the drops `0x28262a0`/`0x29e7380`/`0x29ef330` (25/13/14). That makes 1,183 in
all, none outside these FDE extents.

Hooks replace the rest:

- jemalloc `malloc` `0x6355830` and `sdallocx` `0x635de30` become a bump allocator that records
  frees. `realloc` `0x635a7a0` is recorded and returns the same pointer.
- `format_inner` `0x141e3a0` returns a 5-byte label. `Arc::drop_slow` `0x1697b60` is recorded.
  `grow_one` `0x5963570` grows to `max(4, 2 * cap)` pairs.
- Eleven RocksDB entry points `0x5d34520..0x5d34d20` serve a sorted Python key list.
- The imports `memcpy`, `memmove`, `bcmp` and `memcmp` are Python copies.
- The decoder `0x26985d0` writes a synthetic row, or failure tag 2 with error variant 4.
- `spawn_blocking`, `JoinHandle::poll` and `join_error` are hooked. The poll runs the scan on
  the spawned closure's prefix and bounds.
- The typed lookup, both drops `0x29e4c10`/`0x29eaf30`, the conversion `0x1705060`, the row drop
  `0x230e6e0` and the targets of seven panic slots are hooked.

## Implementation and comparison

- `src/evm-rpc/src/handlers.rs`: `handle_fee_history` now collects the stored blocks of
  `oldest..=newest` before any per-block work. Unless there is one block per height, it returns
  `invalid block range` (-32602), as the reader and future do. Previously it skipped a missing
  height and built a partial history from the remaining rows.
- In the same file, `fee_history_error` gives tags 9 and `0x17` their native messages,
  `invalid block range` and `invalid reward percentiles`. The handler previously sent the Rust
  variant names `InvalidBlockRange` and `InvalidRewardPercentiles`.
- `src/evm-rpc/tests/fee_history_handler.rs` adds three tests:
  - `a_block_missing_from_the_range_rejects_the_request` drives `gap-middle`, `gap-newest`,
    `gap-oldest`, `all-missing`, `capped-gap`, `near-genesis-gap`, `single-missing` and one gap
    with rewards through `eth_feeHistory`.
  - `complete_ranges_ignore_neighbouring_blocks` covers `neighbours-outside`, `capped-complete`
    and `near-genesis`.
  - `percentile_order_is_checked_before_the_range_read` checks that validation comes first
    (`0x2a20078..0x2a200b2` precedes the read).
- Control: two of the new tests fail against the previous handler. For `gap-middle` it returned
  `"gasUsedRatio":[0.5,0.5]` with `oldestBlock` `0x8`. With the change, all 60 crate tests pass
  ([tests.log](tests.log)).
- Dependents: the changed method and function are private. `src/hl-node` imports constants,
  `FeeHistoryResult`, `compute_fee_history_range`, `validate_reward_percentiles` and
  `parse_number_text` from this crate, all unchanged, and it does not use `EvmRpcServer`.

No byte comparison, build identity or progress gate is requested.

## Results and limitations

Metrics:

- 32 interpreted cases: 17 future, 10 reader, and 5 future with a supplied reader result.
- 6/6 code controls behave as stated. Four change the outcome; two show that a single check
  suffices.
- 89 static facts.
- 9/9 handler tests and 60/60 crate tests pass.

Limits:

- `tools/x86_115.py` models x86-64 and is not hardware.
- The RocksDB iterator, allocator, tokio boundary and decoder are hooks. The task runner's own
  code is not interpreted; its query fields and its `Ok` word are asserted statically.
- Rows are synthetic, and the key prefix is a stand-in (the scan only compares and copies it).
  How the scan treats real stored values depends on the decoder, which RE-009 maps.
- Only the explicit-number selector is driven. `latest`, `pending` and `earliest` reach the
  height resolver `0x2a21c70` first.
- The response for tag `0x27` (storage or join failure) is not reconstructed, and the in-memory
  backend has no such failure.
- The wire text for tag 9 comes from the request-admission packet's tables, not from this
  interpretation.

Next question: drive the future from the unresumed state through the per-block body, reward
window and tail on rows produced by this scan, with growth calls served. That would compare the
complete `FeeHistory` value with `handle_fee_history` on the same stored blocks. (Done in
[whole future](../RE-011-node115-fee-history-whole-future/README.md): 20 returned values equal the
`eth_feeHistory` response byte for byte.)
