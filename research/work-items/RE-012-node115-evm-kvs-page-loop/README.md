# RE-012: the EVM snapshot page loop `0x2ae27c0` (node/src/evm_kvs.rs:17) reproduces from source

Component `node-runtime`, Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The ELF is read, never executed; the harness
is compiled, never run. No gate changes.

## Result

`0x2ae27c0..0x2ae3cbf` (5,375 B, one complete FDE) is the poll of the async page loop that the registered and
replica gossip listeners await at `0x2ad29c3` and `0x2ace9ba`. A rustc 1.95.0 build of `harness/` with thin
LTO, overflow checks and 6 codegen units for the harness crates gives one function whose bytes equal node 115
outside the 120 relocation fields: 4,895 of 4,895 compared bytes, 4,902 raw-equal (`offline.log`,
`records.json`). The window is registered as `node115-unit-sweep-2ae27c0` in
`research/byte-windows/residual-unit-sweep.json`, component node-runtime, first-party. Relocation destinations
are checked against node 115, one destination per harness symbol and offset; they are not copied from it. 1 of 7
panic `Location` constants is equal; the others name harness files.

## What the loop does (from the reproduced code)

- Starts a timer, builds `{dir}/{RocksDbShard::EvmState}` and opens it with
  `DB::open_for_read_only(&Options::default(), path, true)` at `0x2a0db40`. An open error becomes error variant 63
  with the RocksDB message moved in. The database goes into an `Arc`.
- Loop: time the page; move the cursor, an `Option<Box<[u8]>>` that starts as `None`, and an `Arc` clone into a
  blocking task named `write_evm_kvs_batch` through the base `spawn_blocking` wrapper at `base/src/lu.rs:116`
  (tokio instance `0x2b3ccc0`). A join failure becomes an `anyhow` error through `0x2a90e10` and then variant 63
  with its text. An empty page ends the loop. Otherwise the last key is cloned as the next cursor, the page is
  written with `write_batch` at `0x2ae3cc0` as `EvmKvsMsg::Batch`, the build-mode lazy value is touched and four
  totals are updated: bytes, saturating; page-read seconds and write seconds, where +inf saturates to 2^64 and NaN
  or a negative sum becomes 0; and a saturating batch count that is never read.
- After the loop: `write_batch(EvmKvsMsg::Done)` adds to the write total, the total time is measured, a critical
  report `rocksdb from tcp stream large` with `n_total_bytes` goes to the sink `0x150b310` when the byte total
  is at least 50,000,000,000, and one line is printed:
  `<UTC time> WARN >>> <program> @@ wrote evm kvs to stream @@ [tcp_stream.peer_addr(): ..] @ [n_total_bytes: ..]
  @ [total_batch_duration: ..] @ [total_write_duration: ..] @ [elapsed: ..]`.

## Observed and inferred

Observed, because the build reproduces it: the frame layout (upvars at `+0x0..0x28`, the stream and source
copies, the four totals at `+0x68..0x88`, the cursor at `+0x470`, drop flags at `+0x99..0x9b`), the call and
data references, the messages and field names above, and the order of every operation.

Inferred, not established:
- Names and types of the stand-ins: `EvmSource { dir: String, id: u64 }`, 32 bytes whose second word is only
  copied; the error enum `E` with 68 variants, from RE-012-node115-evm-kvs-batch-write; `read_page`, the task
  body, which is another function and is not compared here; `Fields` and `report` for the crit sink; `Short` for
  the 10,000-byte limited display.
- Several spellings are build forms chosen because they reproduce the code, not claims about the original text.
  The byte total is an `overflowing_add` test with a `saturating_add` fallback; plain `saturating_add` leaves 7
  lines different. The seconds sanitiser tests `is_infinite() && is_sign_positive()` first. The path is built by
  a helper in the base stand-in crate, because the `&str` Display it references is another crate instance in
  node 115. Base also drops an `Arc<DB>`, so that `Arc::drop_slow`, marked `inline(never)`, is an upstream
  instance called through the GOT as in node 115. The loop is awaited from two parent futures, not address-taken.
- `check.py` keys data bindings by symbol and addend for this packet only, because the two lazy statics are read
  at several offsets: `0x64f0190`, `0x64f0198`, `0x64f01a8` and `0x64f01c0`, `0x64f01d8` in node 115.

## Controls, see offline.log

From a scratch copy of the harness with the same files and absolute dependency paths, normalised instruction diff
lines against node 115: final source 0; `saturating_add` for the byte total 7; an `== INFINITY` sanitiser 209; a
closure that names the database before the cursor 25, because the task-closure drop order changes; the poll
address-taken 93; harness codegen units 3, 4, 5 and 8 give 348, 498, 328 and 313. The packet checker also runs its
fixed-byte controls.

## Reproduce

    python3 -B research/work-items/RE-012-node115-evm-kvs-page-loop/check.py --out $TMPDIR/sweep
    python3 tools/run_tests.py --only tests/test_residual_unit_sweep_115.py

The build needs crates.io access for the registry crates in `harness/Cargo.lock`.
