# RE-012 #3911: replay the #115 `Client::write` poll 0x5ab2e60 with scripted socket and timer results

- Component ID: `transport` (issue #3911: client write behavior, "timeout", "short writes", "backpressure"; the `Client::write` poll whose registry window is still `extent-mismatch`)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: rebased on origin/main after `f91de85a40`. This packet imports the Run class and payload generator of [RE-012-i3911-frame-writer-replay](../RE-012-i3911-frame-writer-replay/README.md), and through it the Machine and template renderer of [RE-012-i3911-frame-reader-replay](../RE-012-i3911-frame-reader-replay/README.md).
- Claim status: observation for the interpreted #115 paths and the recorded boundary inputs; inferences listed below
- Scope included: the `Client::write` poll `0x5ab2e60..0x5ab3a4d` (3,053 B, exact FDE) and the frame writer it awaits (`0x5ab6ce0` and `0x5ab5be0`, run as #115 code). The Rust side is `Client::write` in `src/net-utils/src/tcp/client.rs`.
- Scope excluded: byte identity (no registry window or extent status changes; [RE-012-node115-client-write-poll-partial](../RE-012-node115-client-write-poll-partial/README.md) owns the rebuild); the nonzero mode path at `0x5ab3406` (`write_raw`, not reachable from this entry because `0x5ab2ee7` stores mode 0); the second caller `0x5a646f9`; real Tokio timers and sockets.

## Reproduce

```bash
python3 research/work-items/RE-012-i3911-client-write-replay/verify.py              # replay, compare with vectors.tsv/records.json
python3 research/work-items/RE-012-i3911-client-write-replay/verify.py --self-test  # plus the 4 byte-patch controls
CARGO_HOME=$PWD/work/cargo-empty CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/net-utils/Cargo.toml --features tcp-client --lib write_replay_115
```

The run is static and offline; the binary is never executed. `offline.log` holds the output of the
three feature sets, the vector mutations and the reconstruction mutations.

## Evidence

### Harness

The `Client::write` future: client pointer `+0x00`, payload pointer `+0x08`, length `+0x10`, f64 outer
seconds `+0x18` (`0x5ab2e9f..0x5ab2eae`), state byte `+0xb00` (`0x5ab2e88`). The client holds its
`Option<Stream>` inline at `+0x00`, with the tag 2 meaning None (`cmp dword [client], 2` at `0x5ab2eee`),
and the description `String` at `+0x98` (`0x5ab2f12`, `0x5ab303c`). The harness calls
`0x5ab2e60(rdi = future, rsi = cx)` once per scripted poll; `rax` 1 is Pending, otherwise `rdx` is the
error or 0 (`0x5ab3758..0x5ab375d`).

Run as #115 code: `0x5ab2e60`; the frame writer shell `0x5ab6ce0`, body poll `0x5ab5be0` and every function
the writer packet runs; `0x5a47f20`, `0x5a44d30`, `0x5a419b0`, `0x5a483f0`, `0x5a3bb10`; `0x5c84210`.
Scripted, with inputs recorded:
- the socket `poll_write` `0x5cdfc90`, the clock `0x5c842e0`, `Duration::from_secs_f64`, the runtime handle;
- the timer entry poll `0x5ce94c0`. A poll marked `T` fires every timer; `O` fires only the outer timer,
  identified by its entry argument `rsi = future + 0x710` (`0x5ab35e8`);
- `fmt::format` `0x141e3a0`. It renders the observed template with the observed arguments, so labels and
  messages are the strings #115 builds. Two formatter roles are added to the reader packet's set:
  `0x59dbfb0` loads `(ptr, len)` from `+8`/`+0x10` of a `&String` and jumps to `Formatter::pad`, which makes
  it `<String as Display>`. `0x5829ea0` is the 10,000-byte limited adapter, with the same body as the
  reader packet's `0x5829ba0`, over `0x4f0d8d0`. That inner function loads a `&String`'s `(ptr, len)` and
  jumps to `<str as Debug>`. Descriptions that would need escaping or truncation are refused rather than
  modelled;
- the String-to-error `0x4ece230`, which reads the String it is given, and the io and length error converters;
- the `Option<Stream>` drop `0x5b26b00`, which records the client offset and the tag it sees.

### Observations (10 cases)

| Case | #115 result | Stream after |
| --- | --- | --- |
| client tag 2 (`disconnected`) | `TcpClient not connected @@ [self.desc: "peer-a"]`; no write, no label | None (drop called on the None tag) |
| whole, short + Pending, compressed (2,000 B on port 4001), raw on port 3999 | `Ok(())`; the frame bytes of the writer packet | kept, no drop call |
| I/O error after 4 bytes, WriteZero | the scripted error, io kind 23 | dropped, tag set to 2 |
| outer deadline, before and after progress (`O`) | `lu::timeout TcpClient write <desc>: deadline has elapsed` | dropped |
| both deadlines (`T`) | `lu::timeout tcp_chunk: deadline has elapsed` | dropped |

Binary-backed facts:

- **Disconnected client.** The check at `0x5ab2eee` comes before any label is formatted. The message
  uses template `0x4492a0` with the static `TcpClient not connected` (`0x93c582`, 23 bytes, passed as
  `(ptr, 23 << 1 | 1)`) and the Debug-quoted description.
- **Label.** `format!("TcpClient write {}", description)` (template `0x441667`) is built after the
  connected check; its buffer is released through the sized free at `0x5ab363e` or `0x5ab3781`
  before the poll returns Ready.
- **Deadlines.** The outer `from_secs_f64(seconds)` comes first, then the inner write's chunk deadline of
  20.0 s. The inner record is cleared to the Default tag at `0x5ab354b` even though its inactive f64 is
  60.0. On each Pending poll the inner chunk timer is polled before the outer timer
  (`timers: chunk, outer, ...`). When both have expired, the inner `tcp_chunk` timeout completes first
  and the outer timer is not polled.
- **Invalidation.** Every error, including the disconnected one, calls `0x5b26b00` on the client and
  stores tag 2 at `0x5ab3658`. Success leaves the stream in place.
- Coverage: 364 of 588 instructions of `0x5ab2e60`. Not executed: the raw-mode branch, the resumed
  outer states that enter through `+0xaf9`, allocation-failure and panic paths, and landing pads.

Byte-patch controls (`verify.py --self-test`), each changing at least one case:

| Control | Site | Cases changed |
| --- | --- | ---: |
| None niche 2 to 3 | `0x5ab2ef0` | 1 |
| invalidation store tag 2 to 0 | `0x5ab3658` | 6 |
| inner delay tag Default to Explicit (60.0 s chunk deadline) | `0x5ab354b` | 9 |
| outer timer `je` to `jmp` (fires while Pending) | `0x5ab35f8` | 4 |

### Rust comparison (`src/net-utils/src/tcp/client/write_replay_115.rs`)

`Client::write` gets the same per-poll socket script through an `AsyncWrite` stub. To allow that,
test builds of `net-utils` declare `Client<S = TcpStream>`, and a `socket_impl!` macro expands the
`disconnected`, `write` and `write_inner` items into either `impl Client`
(other builds, unchanged and non-generic, so the write future is still instantiated in `net-utils`) or
`impl<S: AsyncWrite + Unpin> Client<S>` (test builds). The method text is the same in both forms.

The test uses a paused current-thread runtime:
- `O` advances the clock by the outer seconds plus 1 ms, which stays below 20 s.
- `T` advances 61 s.

It compares:
- the Pending/Ready sequence;
- the offered lengths;
- the requested-byte deltas;
- the accepted bytes;
- the result, including both message texts;
- the LZ4 counters;
- whether `client.stream` is None afterwards.

All 10 cases pass under `--all-features`, `--features tcp-client` and `--features tcp-client,channels`. The
whole `net-utils` suite passes under the same three feature sets, and `cargo build --release --all-features` succeeds.

### Controls (`offline.log`)

- Vector mutations, each failing the test: the outer timeout description, the requested delta of the
  compressed case, and the invalidation flag.
- Reconstruction mutations of `client.rs`, each failing the test (file restored):
  - removing the `self.stream = None` on error;
  - the label `TcpClient Write`;
  - `write_inner(.., true)` (raw mode);
  - the text `TcpClient not Connected`.

## Inferences and unknowns

- The timer's "Ready" result comes from the harness. The order of the chunk and outer timer polls is
  observed; how Tokio decides that a deadline has expired is not.
- The roles of `0x5ab2e60`'s helpers (`0x5a47f20`, `0x5a44d30` and others) are not named here. They run
  as #115 code.
- Description escaping and the 10,000-byte limit of `0x5829ea0` are not exercised.

## Results and limitations

- 10/10 vectors match between #115 `0x5ab2e60` and `Client::write`. All 4 byte-patch controls change the
  observations.
- This is behavior evidence only. No byte window, extent status or progress gate changes.
- Next question: replay the client read path (`Client::read_response_with_alert`, awaited by the
  RPC exchange at `0x59f7c13..0x59f903f`) with the reader packet's script set. Alternatively, cover the `+0xaf9` resume states by driving the
  second caller `0x5a646f9`.
