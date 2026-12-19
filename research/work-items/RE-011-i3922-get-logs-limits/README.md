# RE-011 · #3922 · eth_getLogs limits, bounds and permit threshold

- Component ID: `evm-rpc`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none (no source); alloy `Filter`/`BlockNumberOrTag` field
  names are used only as labels for the layouts observed below.
- Claim status: observation (interpreted target code) for the decisions and messages listed;
  inference where marked.
- Scope included and excluded: the first poll of the `eth_getLogs` request future `0x2a2cb70`
  (FDE `0x2a2cb70..0x2a2f0c7`) from its initial state up to the first call of the log scan.
  The scan itself, the internals of the range limiter `0x2502740`, the permit poll `0x2a04070`,
  filter deserialization and the HTTP envelope are excluded.

Question: the #3922 checklist asks for interpreted `eth_getLogs` vectors for the address limit,
the block-range limit, topic filters and a missing block. What does #115 decide, in what order,
with which error codes and messages?

## Evidence

- Change types: non-ui
- Proof of change: `vectors.jsonl` holds 48 interpreted polls. The Rust handler reproduces 47 of
  them through `EvmRpcServer` (`src/evm-rpc/tests/get_logs_limits_115.rs`); the 48th has a set
  size of 2^64-1, which no request can express. Before this change the handler disagreed on the
  limit message, the reversed range, the span limit, pending bounds, unknown hashes, the permit
  threshold and the permit error (each restored as a mutation in `rust_mutations.py`, all fail).
- Runtime logs: [offline.log](offline.log). No target execution.
- Test results: Python 3.12.3, capstone 5.0.7, rustc/cargo 1.95.0. `verify.py`: 31 static checks
  and the vector comparison pass; four one-byte target mutations each change 1 to 3 rows. The
  `evm-rpc` crate tests pass (including the new replay). Eight Rust mutations each fail the replay.

```sh
d=research/work-items/RE-011-i3922-get-logs-limits
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
python3 -B "$d/rust_mutations.py"   # optional, rebuilds the crate eight times
```

## Static observations

All addresses are virtual addresses in the pinned ELF.

1. Five limit checks. At `0x2a2cfab..0x2a2cfef` the poll compares five words of its state,
   `+0x410`, `+0x458`, `+0x4a0`, `+0x4e8` and `+0x530` (filter `+0x40` and then a stride of
   `0x48`), each with `cmpq $0x3e8` and `ja`. The scan setup at `0x2a2d692..0x2a2d6dd` reads the
   first of them as the `items` word of a hashbrown table (control pointer `+0x3f8`, bucket mask
   `+0x400`, items `+0x410`). Inference: the five counts are hash-set sizes, so duplicates count
   once.
2. The over-limit message is `format!` of the template at `0x433a74`
   (`"\x33query exceeds max addresses or topics per position \xc0\x00"`) with the u64 at
   `0x459c00` (1000) and the Display slot `0x64df6c8` -> `0x1689420`. The error tag byte is `0x15`.
3. Bounds. Filter byte `+0` selects a hash (`1`) or a range (`0`). `0x232df90` (RE-015 stream F,
   `evm_store.rs:452`) resolves `fromBlock` first (`0x2a2d3f6`), then `toBlock` (`0x2a2d44a`),
   or the hash (`0x2a2d347`). A failed resolution leaves with error tag 4.
4. `to < from` gives tag 9 (`movb $9, %bpl` at `0x2a2d46e`). `to - from > 1000`
   (`0x2a2d820`) formats `"\x1equery exceeds max block range \xc0\x00"` at `0x444d10` with the
   same 1000 through `0x294a360` (FDE `0x294a360..0x294a3d8`), tag `0x15`.
5. Spans of 10 or more call `0x2502740` with the client key (17 bytes at state `+0x582`), the
   count `span / 5 - 1` (`imull $0xcccd` at `0x2a2d89a`, skipped when the quotient is 0 or 1) and
   Location `0x6445070` (`evm_rpc/src/evm_store.rs:155:37`). A true result gives tag `0x26`.
6. Spans above 4 (`cmpq $4` at `0x2a2d37c`) poll the permit `0x2a04070`; 4 or less go straight to
   the scan (`0x2a2d637`, first call `0x5c842e0`). Permit byte `0x29` returns Pending, `0x28`
   continues, any other byte becomes the error tag.
7. Errors go through GOT `0x64e2230` -> `0x1705060`; tags 0..36 delegate through `0x64e2238` ->
   `0x5bdbf30`, whose table `0x941b08` sends tag 21 (`0x15`) to `0x5bdc392` (the String is the
   message, code word `0x454470` = kind 5, -32602), tag 4 to `0x5bdc158` and tag 9 to `0x5bdbf5a`.
   Tag 38 (`0x26`) stays in `0x1705060` (-32005, RE-011-i3922-api-error-convert).

## Interpreted vectors

`emulate.py` runs the poll from state 0 with `tools/x86_115.py`. Target code runs for the poll,
the resolver, `format_inner` with u64 Display, `0x1705060`, `0x5bdbf30` and its Display arms, so
every code and message below is produced by target code. Hooks serve jemalloc
malloc/sdallocx/realloc, memcpy, the context lookup `0x2a06530` (success arm, carries the client
key at `+0x78`) and head read `0x2a06710` (head 1,000,000), the hash index `0x2698b20`, the range
charge `0x2502740` (records the count; answer from the vector), the permit poll (pending by
default, or a supplied `0x28`/`0x26`), three drops, and the CPU-feature word `0x6500098`
(initialized, SSSE3 bit clear, so the scalar hex loop of `0x5bddcb0` runs).

| Input | #115 result |
| --- | --- |
| any set count 1001 (each of five), or 2^64-1 | -32602 `query exceeds max addresses or topics per position 1000`, before any bound is resolved |
| all five counts 1000 | accepted |
| `toBlock = fromBlock - 1` | -32602 `invalid block range` |
| span 1001, 5000; `earliest..latest`; `0..latest` | -32602 `query exceeds max block range 1000` |
| span 0, 1, 4 | scan, no permit, no charge |
| span 5, 9 | permit, no charge |
| span 10, 14, 15, 999, 1000 | charge 1, 1, 2, 198, 199, then permit |
| charge rejected (span 10, 1000) | -32005 `rate limited` |
| permit answer `0x26` (span 5, 1000) | -32005 `rate limited`; `0x28` continues to the scan |
| absent, latest, finalized, safe bound | head; earliest is 0; a number above the head is kept |
| `pending` as either bound | -32001 `block not found: pending` (from is resolved first) |
| unknown `blockHash` | -32001 `block not found: hash 0x11...11` |
| known `blockHash` | span 0: scan without permit or charge |

Mutations of the target (`emulate.py --check`): set limit 1000->999 (2 rows change), span limit
1000->999 (3), permit threshold 4->5 (3), reversed-range tag 9->8 (1).

## Implementation and comparison

- `src/evm-rpc/src/limiter.rs`: `MAX_LOG_BLOCK_RANGE`, `LOG_BLOCK_RANGE_ERROR`,
  `RATE_LIMITED_CODE`/`RATE_LIMITED_MESSAGE`, `log_scan_needs_permit` and `log_range_charge`.
- `src/evm-rpc/src/handlers.rs` `handle_eth_get_logs`: distinct counts, the full limit message,
  block option decoded before the limits, `fromBlock` then `toBlock`, pending and unknown hash as
  -32001 `block not found: ...`, `invalid block range`, the span limit, the charge (recorded in
  `InMemoryEvmRpcBackend::log_range_charges`, rejected when `reject_log_range_charges`), and the
  permit only above span 4, with -32005 `rate limited` when it is not granted.
- `src/evm-rpc/tests/handlers_and_routing.rs`: the over-limit request used 1001 copies of one
  address. #115 counts that as one address, so the test now uses 1001 distinct addresses.
- The admission is the public `evm_rpc::admit_log_filter` (returns `LogAdmission`: distinct
  sets, bounds, `range_charge`, `needs_permit`). `src/hl-node` now uses it for its own
  `eth_getLogs` (`http_server/rpc_params.rs::log_admission`, head = the engine's latest height,
  no indexed EVM hashes). It takes the filter permit only when `needs_permit`, with -32005
  `rate limited` when refused; previously it took the permit before parsing for every request
  and answered -32000. Its old count-only check accepted 1001 copies of the invalid address
  `0x00` as an over-limit filter; it now returns invalid params, and 1001 copies of one valid
  address are accepted (one set item). The per-client charge has no budget model in `hl-node`.
- `tools/x86_115.py`: `pinsrw` (66 0F C4) was undecodable. The blocker: u64 Display `0x1689420`
  uses it at `0x1689495`, so the messages could not be produced by target code. The decoder now
  inserts the word. offline.log records a memory-form and a register-form decode and
  `tests/test_re003_x86_115_check.py` (63 passed).

## Results and limitations

- 48 interpreted vectors; 47 replayed in Rust, 0 differences. No byte window or progress gate is
  claimed; `identity` and `behavior` are unchanged.
- Unknown: what `0x2502740` counts (per-client budget and refill), how a Pending permit is
  later resolved, the scan and its result encoding, the reply for a `blockHash` combined with a
  bound (`.rodata` `0x5f3e66` holds alloy's message; the handler returns invalid params), and the
  mapping of the five native tables to address and topic positions (identical checks).
- `src/hl-node` still returns an empty log list: it holds no EVM headers, receipts or logs.

Next question: interpret the scan after `0x2a2d637` (it builds a hash-set iterator over the
address table; the poll also references Location `0x6445088`, `evm_store.rs:113`) so `eth_getLogs` results,
not only its admission, are checked against #115.
