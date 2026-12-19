# RE-012 #3911: replay the #115 frame writer with scripted poll_write results

- Component ID: `transport` (issue #3911, behavior gate items "short writes", "backpressure", "timeout", "malformed compression" on the write side)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: rebased on origin/main after `3f9ccd1d96`; this packet sits on top of [RE-012-i3911-frame-reader-replay](../RE-012-i3911-frame-reader-replay/README.md), whose `verify.py` it imports for the fs-segment Machine, the template renderer and the Elapsed literal
- Claim status: observation for the interpreted #115 paths and the recorded boundary inputs; inferences listed below
- Scope included: write shell `0x5ab6ce0..0x5ab6deb` (267 B) and body poll `0x5ab5be0..0x5ab6cdc` (4,348 B). Inside the body poll that covers the size/port compression choice, both LZ4 compressors, the 5-byte prefix, the chunked `write_all` and the chunk deadline. The Rust side is `Stream::write_frame` / `write_timed` / `write_body` in `src/net-utils/src/tcp/asynchronous.rs`.
- Scope excluded: byte identity (no registry window changes); frames above one 4,000,000-byte chunk, because the interpreter heap is 4 MiB; the listener writer `0x2b7a290` and the client writer `0x5ab2e60`; real Tokio timers and sockets.

## Reproduce

```bash
python3 research/work-items/RE-012-i3911-frame-writer-replay/verify.py              # replay, compare with vectors.tsv/records.json
python3 research/work-items/RE-012-i3911-frame-writer-replay/verify.py --self-test  # plus the 7 byte-patch controls
CARGO_HOME=$PWD/work/cargo-empty CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/net-utils/Cargo.toml --all-features --test frame_writer_replay_115
```

The run is static and offline; the binary is never executed. `offline.log` holds the output.

## Evidence

### Harness

The input record is the `write_timed` future:

| Offset | Field |
| --- | --- |
| `+0x00` | delay tag: 0 means Default, 1 means Explicit |
| `+0x08` | f64 seconds |
| `+0x10` | stream |
| `+0x18` / `+0x20` | payload pointer and length |
| `+0x310` | state |

The stream carries the traffic-out Arc at `+0x78` and the port at `+0x90`. The harness calls `0x5ab6ce0(rdi = record, rsi = cx)` once per scripted poll. An odd `rax` means Pending; otherwise `rdx` holds the error, or 0 for `Ok(())`.

These functions run as #115 code:
- the shell, the body poll and its drop `0x5a59590`
- the timer drops `0x5a47700 0x5a47a00 0x5a52490 0x5a423a0`
- the timeout error builder `0x5aa9050`
- `0x5c84210` and `0x5cf1ce0`
- `0x5963a10`
- the compressors `0x477e950` and `0x477f040`, with callees `0x477e5c0 0x477e7c0 0x477f750`

These boundaries are scripted. Every GOT slot target is checked against `.rela.dyn`.
- The socket `poll_write` `0x5cdfc90` is called as `(stream, cx, ptr, len)`. It returns `rax` = 0/1/2 for `Ok(n)`/`Err`/Pending. The harness logs `len` at every call and keeps the accepted bytes.
- The clock, `Duration::from_secs_f64`, the runtime handle and the timer-entry poll `0x5ce94c0`. The timer entry reports elapsed only on polls marked `T`.
- calloc, malloc, realloc (the shrink after compression) and sdallocx.
- `fmt::format`, `0x4ece230`, the io-to-error converter `0x4ece740` (simple-kind representations are decoded) and the u32 length error `0x4ece720`.
- The LZ4 observer `0x47855c0`.

### Observations (20 cases)

Each case is one script, built from a payload generator that is shared with the Rust test. The cases cover:
- whole, empty and 1,024-byte raw frames
- short writes 1/4/10
- Pending between partial writes
- WriteZero, both first and after progress
- an I/O error
- a chunk timeout, with the default and with an explicit 1.5 s or 3.0 s
- LZ4 frames of 1,025, 2,000, 4,096 and 65,535 bytes, plus 1,025 with short and Pending writes
- the ports 3997, 3998, 3999 and 4000

Binary-backed facts:

- **Compression choice.** The shell computes `len >= 0x401 && (u16)(port - 4000) < 0xfffe` (`0x5ab6d0e..0x5ab6d35`). Payloads of 1,025 bytes or more compress, except on ports 3998 and 3999. Ports 3997 and 4000 compress.
- **Compressor selection.** Below `0xffff` input bytes the poll calls `0x477e950` with an 8 KiB table. At `0xffff` and above it calls `0x477f040` with a 16 KiB table (`0x5ab5cc6`). The compressed frame bytes the socket received are identical to those of the Rust `compress_prepend_size`: 184, 313, 589 and 1,556 wire bytes. The observer receives `(raw, encoded)`, for example `(1025, 179)`. On a compressed frame the poll frees three buffers: the table (8,192 or 16,384 bytes), the compressed body and the wire buffer. The free order is not recorded.
- **Wire format.** The frame is a big-endian `u32` body length (`bswap` at `0x5ab5fd3`), then the marker byte (`0x5ab5ff8`: 1 if compressed), then the body. The whole wire buffer is written as a single chunk of at most 4,000,000 bytes.
- **Requested bytes.** The chunk length is charged once, before the first `poll_write` (`lock add` at `0x5ab6796`). Later polls charge 0.
- **`write_all` is inlined** (`0x5ab67d0..0x5ab6837`). Each accepted `n` advances the slice. A zero write ends with io kind 23 (`WriteZero`, the representation `0x1700000003` at `0x5ab67b7`). Pending suspends with the remaining slice. The writer makes no flush call.
- **Timeout.** The chunk deadline is 20.0 s by default or the explicit seconds. Expiry gives the timeout error `lu::timeout tcp_chunk: deadline has elapsed`, built from template `0x4326d0` via `0x5aa9050`. The timer is polled only after a Pending write.

### Rust comparison (`src/net-utils/tests/frame_writer_replay_115.rs`)

`Stream::write_frame` gets the same per-poll socket script through an `AsyncWrite` stub. Its `poll_flush` is `Ready(Ok)`, as Tokio's `TcpStream` flush is. The test runs on a paused current-thread runtime and advances 61 s before a `T` poll.

For every case it asserts:
- the Pending/Ready sequence
- the offered length at every `poll_write`
- the requested-byte delta per poll
- every byte the socket accepted
- the result: ok, io kind 23, the scripted I/O error, or the exact timeout text
- the LZ4 raw/encoded/blocks counters

All 20 cases pass under `--all-features`, `--features async-tcp` and `--features tcp-client,channels`.

### Controls

- **#115 byte patches.** Each of the 7 patches (`verify.py --self-test`) changes at least one case:
  - the size threshold `0x401` changed to `0x400`
  - the port window base changed from 4000 to 3999
  - the requested charge changed from `lock add` to `lock sub`
  - the WriteZero kind changed from 23 to 21
  - the marker store forced to 0
  - the chunk size changed from 4,000,000 to 4
  - the Pending branch removed
- **Vector mutations.** Each of these fails the Rust test:
  - an offered size
  - one compressed byte
  - the LZ4 counter
- **Reconstruction mutations.** Each of these fails the Rust test (`offline.log`). The file is restored after each run.
  - `> 1024` changed to `>= 1024`
  - port 3998 changed to 3997
  - the `tcp_chunk` label changed
  - the marker forced to 0

## Inferences and unknowns

- The socket, timer and allocator are scripted. The vectors show how the writer reacts to those results, not how Tokio produces them.
- Formatter roles for the timeout text come from the reader packet.
- A body over 4,000,000 bytes produces several chunks, each with its own deadline. That path is not replayed.

## Results and limitations

- 20/20 vectors match between #115 and `Stream::write_frame`. That includes byte-exact LZ4 frames from both #115 compressors.
- Coverage is 50/65 shell instructions and 618/858 body-poll instructions. The unexecuted part is mostly landing pads, allocation-failure branches and panic branches.
- This is behavior evidence only. No byte window, extent status or progress gate changes.
- Next question: replay the listener writer `0x2b7a290`, which inlines the body write, against the same script set.
