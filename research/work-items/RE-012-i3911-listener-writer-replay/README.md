# RE-012 #3911: replay the #115 listener frame writer 0x2b7a290 and frames above one chunk

- Component ID: `transport` (issue #3911, behavior gate items "short writes", "backpressure", "timeout" on the write side; the multi-chunk write named open in the writer packet)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: rebased on origin/main after `17b20a9b13`. This packet imports the Run class, case list and payload generator of [RE-012-i3911-frame-writer-replay](../RE-012-i3911-frame-writer-replay/README.md) (and through it the Machine of [RE-012-i3911-frame-reader-replay](../RE-012-i3911-frame-reader-replay/README.md)) unchanged.
- Claim status: observation for the interpreted #115 paths and the recorded boundary inputs; inferences listed below
- Scope included: the listener `write_timed` poll with the body inlined, `0x2b7a290..0x2b7b523` (4,755 B, exact FDE; registered full length by [RE-012-node115-tcp-write-polls](../RE-012-node115-tcp-write-polls/README.md)); frames of 4,000,000 to 4,000,005 wire bytes on both #115 writers (this function and the RPC shell `0x5ab6ce0` with body poll `0x5ab5be0`). The Rust side is `Stream::write_frame` in `src/net-utils/src/tcp/asynchronous.rs`.
- Scope excluded: byte identity (no registry window changes); compressed frames above one chunk (interpreting LZ4 over 4 MB exceeds the step budget); the client writer `0x5ab2e60`; real Tokio timers and sockets.

## Reproduce

```bash
python3 research/work-items/RE-012-i3911-listener-writer-replay/verify.py              # replay, compare with vectors.tsv/chunks.tsv/records.json
python3 research/work-items/RE-012-i3911-listener-writer-replay/verify.py --self-test  # plus the 7 listener byte-patch controls
CARGO_HOME=$PWD/work/cargo-empty CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/net-utils/Cargo.toml --all-features --test frame_writer_replay_115
```

The run is static and offline; the binary is never executed. `offline.log` holds the output of the
three feature sets, the vector mutations and the reconstruction mutations.

## Evidence

### Harness

`0x2b7a290` takes the same 0x318-byte future as the RPC shell: delay tag `+0x00`, f64 seconds
`+0x08`, stream `+0x10`, payload pointer and length `+0x18`/`+0x20`, state byte `+0x310`
(`0x2b7a2ab`, `0x2b7a2ca..0x2b7a2d9`). It reads the port at stream `+0x90` (`0x2b7a2ed`) and charges
the traffic Arc at stream `+0x78` (`0x2b7af8c..0x2b7af91`), as the RPC writer does. The harness calls
`0x2b7a290(rdi = record, rsi = cx)` once per scripted poll.

The listener calls its own copies of the helpers. Each is paired with the RPC copy of the same exact-FDE
length (`check_pairs`, recorded in `records.json` `pairs`); the role comes from the call site:

| Listener | RPC | Bytes | Role | Here |
| --- | --- | ---: | --- | --- |
| `0x2ac5520` | `0x5a59590` | 160 | write_body future drop (called on `rbx+0x28`) | run |
| `0x231e050` | `0x5963a10` | 142 | | run |
| `0x2a9e950` | `0x5a423a0` | 96 | | run |
| `0x2aaa460` | `0x5a47700` | 141 | | run |
| `0x2aaac50` | `0x5a47a00` | 119 | | run |
| `0x2abc7e0` | `0x5a52490` | 136 | | run |
| `0x2b41590` | `0x5aa9050` | 58 | timeout error builder (template `0x4326d0`) | run |
| `0x2a02640` | `0x4ece720` | 31 | u32 length error | scripted |
| `0x2a026d0` | `0x4ece740` | 100 | io::Error to error | scripted |
| `0x2a02000` | `0x4ece230` | 110 | formatted String to error | scripted |
| `0x2a02070` | `0x4ece1f0` | 51 | static str to error | must not be reached |

Shared code (`0x5c84210`, `0x5cf1ce0`, both LZ4 compressors `0x477e950`/`0x477f040` and their callees)
runs as #115 code; the socket `poll_write` `0x5cdfc90`, `Instant::now` `0x5c842e0`, the timer entry, the
runtime handle, allocation and formatting are the same scripted boundaries as in the writer packet, with
the same GOT slot checks against `.rela.dyn`.

### Observations

**Listener writer, 20 cases.** On the 20 scripts of the writer packet, `0x2b7a290` gives exactly the
vectors of the RPC writer: `vectors.tsv` is byte-equal to the writer packet's (SHA-256
`6274a4dd9373d9d2cae46ba7b942204a288310b77c24085254398ec41514eef1`), and every record field except
the future's state byte (`seen` and `state` excluded) is equal: offered lengths, requested-byte deltas,
accepted bytes including both LZ4 compressors' output, results, observer calls, durations, timer polls
and frees. Coverage: 665 of 914 instructions of `0x2b7a290` executed.

Byte-patch controls on the listener copy (`verify.py --self-test`), each changing at least one case:

| Control | Site | Cases changed |
| --- | --- | ---: |
| size threshold `0x401` to `0x400` | `0x2b7a2e1` | 1 |
| port window base 4000 to 3999 | `0x2b7a2e9` | 2 |
| requested charge `lock add` to `lock sub` | `0x2b7af90` | 20 |
| WriteZero kind 23 to 21 | `0x2b7afb7` | 2 |
| marker store forced to 0 | `0x2b7a758` | 6 |
| chunk size 4,000,000 to 4 | `0x2b7a7d1` | 20 |
| Pending branch removed | `0x2b7b030` | 5 |

**Frames above one chunk, 8 cases, both writers.** Raw frames on port 3998 (never compressed) are
replayed on `0x2b7a290` and on `0x5ab6ce0`/`0x5ab5be0`. The payload sits in the bump region and the
interpreter heap is raised to 20 MiB for these runs only (`X.HEAP_SIZE` is restored afterwards). For
each case the two writers give equal records outside the state byte, and the accepted bytes are a prefix
of the raw frame (big-endian length, marker 0, payload) of the recorded length (`chunks.tsv`). Observed:

- The wire buffer is cut into 4,000,000-byte chunks: a 3,999,995-byte payload (4,000,000 wire bytes) is
  one chunk; 3,999,996 bytes give chunks of 4,000,000 and 1.
- Each chunk is charged to the requested counter before its first `poll_write`: `R:4000000+5:4000005` in
  one poll, and `P:4000000+5:4000005,R:5:0` when the second chunk suspends.
- Each chunk gets its own deadline: `Duration::from_secs_f64` is called once per chunk (`durations`
  `[20.0, 20.0]`, or `[2.0, 2.0]` with an explicit 2.0 s). An expired timer after a Pending second chunk
  gives `lu::timeout tcp_chunk: deadline has elapsed` with only the first chunk written.
- WriteZero (io kind 23) and an I/O error in the second chunk end the frame after 4,000,000 bytes; there
  is no retry.
- The write path makes no formatting call (`formats` 0) except for the timeout error: unlike the
  reader, the #115 writer prints no progress line for multi-chunk frames.
- Only the wire buffer is freed (4,000,000 to 4,000,005 bytes); the raw payload stays borrowed.

### Rust comparison (`src/net-utils/tests/frame_writer_replay_115.rs`)

The test now replays three vector files through one `replay` function: the writer packet's
`vectors.tsv`, this packet's `vectors.tsv` (listener) and `chunks.tsv`. For `chunks.tsv` column 7 is
the accepted length as a prefix of the raw frame; the test rebuilds the frame and requires the length to
lie inside it. Each test uses its own endpoint subnet (`198.19.115/116/117.x`) so the concurrently
running tests do not share registry counters. All three tests pass under `--all-features`,
`--features async-tcp` and `--features tcp-client,channels`.

### Controls (`offline.log`)

- Vector mutations of `chunks.tsv`, each failing the multi-chunk test: the requested total of
  `two_chunks_one_byte`, its prefix length (down and up by one), and the second-poll requested delta of
  `second_chunk_timeout`. A mutation of the listener `vectors.tsv` offered length fails the listener test.
- Reconstruction mutations of `asynchronous.rs` (restored after each run): chunk size `CHUNK_BYTES + 1`
  and `CHUNK_BYTES - 1` both fail the multi-chunk test.

## Inferences and unknowns

- The pairing of listener and RPC helper copies rests on equal FDE lengths and call-site roles; the
  copies are run (or scripted) on their own bytes, so the replay does not depend on the pairing beyond
  choosing which ones to script.
- The scripted timer elapses only on `T` polls, so the vectors cannot distinguish a per-chunk deadline from
  one deadline over the whole frame in Rust; the per-chunk deadline is shown on the #115 side by the
  `durations` record (one `from_secs_f64` per chunk). The Rust model awaits `deadline::transfer` once per
  chunk.
- Compressed multi-chunk frames (payloads whose LZ4 output exceeds 3,999,995 bytes) are not replayed.

## Results and limitations

- 20/20 listener vectors equal to the RPC writer vectors and to `Stream::write_frame`; 7/7 listener
  byte-patch controls change the observations.
- 8/8 multi-chunk cases equal between the two #115 writers and `Stream::write_frame`.
- Behavior evidence only. No byte window, extent status or progress gate changes.
- Next question: replay the `Client::write` poll `0x5ab2e60` (3,053 B, still extent-mismatch) on the
  same socket scripts, which needs its connect boundary scripted.
