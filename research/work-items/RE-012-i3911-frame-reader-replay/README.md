# RE-012 #3911: replay the two #115 frame readers with scripted poll_read results

- Component ID: `transport` (issue #3911, behavior item "Replay the two frame readers in the interpreter with scripted `poll_read` results")
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `c260e052cac5187b8f576c568972bb7eb1d81cb9` (origin/main when the vectors were generated)
- Claim status: observation for the interpreted #115 paths and the recorded boundary inputs; the inferences are listed separately below
- Scope included: RPC frame-read poll `0x5ab4390..0x5ab5b4d` (6,077 B) and listener frame-read poll `0x2b788e0..0x2b79e2e` (5,454 B), their read futures, timer drops, timeout error builders and the LZ4 decoder, driven poll by poll with scripted socket results. The Rust side is `Stream::read_bytes` in `src/net-utils/src/tcp/asynchronous.rs`.
- Scope excluded: byte identity (no registry window changes), the 4,000,000-byte progress print (`0x5ab555d`/`0x2b79856`; the interpreter heap is 4 MiB), real Tokio timer registration, the socket implementation `0x5cdfa50`, and allocation failure.

## Reproduce

Static and offline. The binary is never executed; `tools/x86_115.py` checks the SHA-256 and interprets its bytes.

```bash
python3 research/work-items/RE-012-i3911-frame-reader-replay/verify.py              # replay, compare with vectors.tsv/records.json
python3 research/work-items/RE-012-i3911-frame-reader-replay/verify.py --self-test  # plus the 17 byte-patch controls
CARGO_HOME=$PWD/work/cargo-empty CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/net-utils/Cargo.toml --all-features --test frame_reader_replay_115
```

The verifier ran under Python 3.12.3, and the Rust test under rustc 1.95.0 with the crate lock. `offline.log` holds the output.

## Evidence

### Harness (`verify.py`)

Each case starts the 40-byte input record that both callers build (stream `+0`, header-timer byte `+8`, description `+0x10/+0x18`, limit `+0x20`, state `+0x48 = 0`). It then calls the poll entry once per scripted poll with `(rdi = output, rsi = future, rdx = cx)`. The output's first word decodes as follows: `0x8000000000000001` means Pending, `0x8000000000000000` means `Err(word1)`, and anything else is `Ok(Vec{cap, ptr, len})`.

These functions run as #115 code:

| Reader | Functions run as #115 code |
| --- | --- |
| RPC | `0x5ab4390`, read_exact `0x5ab3a50`, timeout error `0x5aa9050`, timer drops `0x5a52490 0x5a423a0 0x5a47120 0x5a462f0 0x5a47790 0x5a466a0` |
| listener | `0x2b788e0`, header future `0x2b780d0`, timed body read `0x2b698f0`, timeout error `0x2b41590`, drops `0x2a9e950 0x2abc7e0 0x2aa8ca0 0x2aa91e0 0x2aaa0e0 0x2aaa730` |
| both | Instant subtraction `0x5c84210`, `0x5cf1ce0`, LZ4 `0x477f8c0` and its overlap copy `0x477e5c0` |

The boundaries below are scripted. `verify.py` checks each GOT slot's `R_X86_64_RELATIVE` target before it uses the slot.

- socket `poll_read` `0x5cdfa50`. The script either fills the ReadBuf, returns Pending, returns EOF (Ok with no fill), or returns an I/O error. The ReadBuf's remaining size is logged at every call.
- `Instant::now` `0x5c842e0`, as a 1 ms-step clock.
- `Duration::from_secs_f64` (slot `0x64e0f70` → `0x15ed960`). It logs the seconds it receives, which are 40.0 and 20.0.
- runtime handle `0x5cf2b50` and timer-entry poll `0x5ce94c0`. The timer poll returns Pending unless the script marks that poll `T`, in which case it returns elapsed.
- `io::Error::new` `0x5c700a0`, the io/String/&str-to-error converters (RPC `0x4ece740 0x4ece230 0x4ece1f0`, listener `0x2a026d0 0x2a02000 0x2a02070`), `fmt::format` `0x141e3a0` and the critical alert `0x150b310`. The verifier records each template address and argument, and the alert's Location.
- calloc `0x6355900`, sdallocx `0x635de30`, memcpy/memmove/memset, and the LZ4 observer `0x47855c0`. The observer records its `(decoded, encoded)` arguments.
- Tokio's context thread-local is read through `fs:`. The verifier decodes the `fs`-prefixed instructions after their prefix and adds a fixed TLS base. These are 6 sites in the RPC poll (`0x5ab498d 0x5ab49c0 0x5ab49c7 0x5ab53ab 0x5ab53db 0x5ab53e0`) and 6 on the listener paths (`0x2b78e6e 0x2b78e9d 0x2b78ea3` and `0x2b69905 0x2b69934 0x2b6993a` in `0x2b698f0`). The state is "registered", with the budget at `Some(128)`.
- `cvtsi2sd xmm, dword` (the 32-bit source form at `0x5ab58ff`, and at `0x2b79bef` in the listener) is outside the shared interpreter, so the packet's `Machine` subclass implements it. It is used only when the measured LZ4 time is converted.

### Observations (62 cases, 88 polls)

There are 31 scripts per reader, covering these cases:

- whole and split frames
- a header split across Pending, and a body split across Pending
- zero length with raw, limit 0 and LZ4 markers
- exact limit, limit + 1 and `0xffffffff` against 11,000,000, plus over-limit after a Pending
- EOF on an empty stream, mid-header and mid-body, and an I/O error in the header and in the body
- LZ4 success (whole and split), an underfilled block, zero offset, a declared size over the limit and a short size prefix
- markers 2 and `0xff`
- a body timeout before and after progress
- a timed header that succeeds, splits, times out, reaches EOF or goes over the limit

The two polls produce **identical** observations on all 31 scripts: status sequence, ReadBuf sizes, requested bytes, result, alert and observer arguments. Binary-backed facts that the vectors fix:

- The header is one 5-byte read_exact. Requested bytes are charged once per read_exact, and before the first socket poll (`lock add [traffic+0x10]` at `0x5ab3a81` / `0x2b78150`). A Pending header charges 5 and later polls charge 0. The body is charged its length.
- A ready read that does not advance the buffer is `io::Error::new(kind 37 = UnexpectedEof, "early eof")` (`0x5ab3af3` / `0x2b781cb`). This holds in the header and in the body.
- The comparison against the limit admits equality, which settles `limit_exact`, `zero_length_limit_zero` and `over_limit_by_one`. Over-limit raises one critical alert at `net_utils/src/tcp/read.rs:35:13` with template `0x445e7d`, then returns the description-free error built from template `0x449e2b`. No body is allocated or read.
- Only marker 1 decompresses (`cmp bpl,1` at `0x5ab4d9d` / `0x2b791c6`); markers 0, 2 and `0xff` return the body unchanged. LZ4 errors come back with the body freed. On success the observer receives `(decoded, encoded)`, for example `(11, 16)`, and the encoded body is freed.
- A zero-length body skips the body read and the timer. With marker 1 it reaches the decoder with an empty input (LZ4 `Header` error).
- The timeouts are the `"lu::timeout "` template `0x4326d0` with label `tcp_read_exact` (20.0 s) or `tcp_bytes` (40.0 s, only when `+8` is set) and the Elapsed text. That text is read from `0x5ce9840`: "deadline has elapsed". The timer entry is polled only after the read returns Pending, and an expired timer ends the frame with that error.

### Rust comparison (`src/net-utils/tests/frame_reader_replay_115.rs`)

The test reads `vectors.tsv` and gives `Stream::read_bytes` the same per-poll socket script through an `AsyncRead` stub. It runs on a paused current-thread Tokio runtime and advances 61 s before each `T` poll. For each case it asserts:

- the Pending/Ready sequence
- the remaining ReadBuf size at every `poll_read` call
- the requested-byte delta after each poll
- the final bytes or error: io kind and message, LZ4 variant, or the exact error text
- the alert text
- the LZ4 raw/encoded/blocks counters

All 62 cases pass with `--all-features`, with `--features async-tcp`, and with `--features tcp-client,channels`.

### Controls

- **#115 byte patches** (`verify.py --self-test`, 17 in total: 8 RPC and 9 listener). Each one must change at least one case's observations. They change these sites:
  - the inclusive limit `jae`→`ja`
  - the marker immediate
  - the header length 5→4
  - the chunk cap 4,000,000→2
  - the big-endian `bswap`
  - the EOF kind 37→21 (header and body)
  - the Pending code
  - the timed-header `je`
- **Vector mutations.** Four mutations of `vectors.tsv` each make the Rust test fail: a requested count, a ReadBuf size, the LZ4 counter and the timeout label.
- **Reconstruction mutations.** Three changes to the Rust reconstruction each fail the test: the body label `tcp_read_exact`, inverting `decompress`, and a 3-byte chunk cap (`offline.log`).

## Inferences and unknowns

- To render the message text, each argument formatter is mapped to a role: `<&str as Display>` `0x5616320`, limited nested Arguments `0x582a220`, limited `&&str` Debug `0x5829ba0` and limited integer Debug `0x582a1a0`. The listener copies `0x24a7c50 0x2600610 0x2600690 0x2600090` are mapped to the same roles. The verifier checks only that each pair has the same FDE length. Escaping of the description (`"a\nb"` → `"a\\nb"`) assumes that the inner `0x5615af0` is `str` Debug. Integers are rendered in decimal.
- The socket, the timer and the allocator are scripted. The vectors show how the polls react to those results; they do not show how Tokio produces them.
- The error-object layouts behind the converters are not compared; only the converter inputs are.

## Results and limitations

- 62/62 vectors match between the #115 polls and `Stream::read_bytes`. 751/1,109 RPC poll instructions and 682/1,001 listener poll instructions were executed.
- The unexecuted remainder is mainly unwind landing pads, the progress print, panic paths and the paths that register the thread-local destructor.
- This is behavior evidence only. No byte window, no extent-mismatch status and no progress gate changes. The two polls stay `extent-mismatch` for identity.
- Next question: replay the progress print at ≥4,000,000 cumulative bytes. That needs a larger interpreter heap or a sparse body buffer.
