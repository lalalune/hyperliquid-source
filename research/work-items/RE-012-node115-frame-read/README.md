# RE-012 | How do the two TCP frame readers suspend and report failure?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` with the
[chunk writer](../RE-012-node115-chunk-write/README.md) and earlier RE-012 work.
Scope covers [Stream](../../../src/net-utils/src/tcp/asynchronous.rs),
[Client](../../../src/net-utils/src/tcp/client.rs), the shared
[TcpError](../../../src/net-utils/src/tcp.rs) and
[regressions](../../../src/net-utils/tests/tcp_polls.rs).

## Observed in the ELF

The [static replay](replay.py) checks 54 calls, 25 spans, 42 RIP references,
11 literal ranges, nine source coordinates and two relative slots.
[Records](records.json) retain the instructions and the full compared FDEs.

* The RPC constructs the inputs at `0x59f8163..0x59f8192` and copies
  0x238 bytes. The listener at `0x2af9449..0x2af9477` stores the same
  record. The first 40 bytes hold a stream pointer at +0, a header timer
  byte at +8, a description at +0x10 and a limit at +0x20. On the first
  poll the saved limit, description and stream move to +0x28, +0x30 and
  +0x40. Both readers dispatch on +0x48.
* At `0x5ab43f1` and `0x2b78941`, zero bypasses the header deadline.
  The timed branch uses 40.0 at `0x4597a8` and the nine-byte label
  `tcp_bytes`. The RPC uses zero. The five-byte header counts toward
  traffic, separately from payload length. Both unsigned comparisons
  at `0x5ab4bfe` and `0x2b7903f` admit equality.
* The oversized branch calls `0x150b310` with read.rs line 35, column 13
  and the template at `0x445e7d`. That message includes the quoted
  description. The second template at `0x449e2b` builds the returned
  error without the description. Both numeric slots use the same
  limited Debug adapter. Its inner formatter references the decimal
  pair table and both hexadecimal digit alphabets. The marker comparison
  at `0x5ab4d9d` or `0x2b791c6` selects decompression only for one.
* A pending body retains the allocation at +0x60, cursor at +0x78,
  current count at +0x80 and operation at +0x88. Each request spans
  at most 4,000,000 bytes. The renewed deadline uses 20.0 at `0x459b70`
  and `tcp_read_exact`. The header and body expiry branches in both
  copies use the template at `0x4326d0` and Elapsed display through
  `0x64e0178`. Inner I/O errors follow a separate path.
* After a successful chunk, both `0x5ab555d` and `0x2b79856` compare
  cumulative body bytes against 4,000,000. Every qualifying completion,
  including a short tail, prints UTC milliseconds, the cached program
  name, description and progress followed by two newlines. Slot
  `0x64f0190` selects `0x15689d0`. It calls current_exe, reverse path
  component iteration and UTF-8 validation. The two overlapping stores
  at `0x5c9a26f..0x5c9a291` construct `/proc/self/exe`. This supports
  using the UTF-8 file name with an empty fallback. The LZ4 calls
  `0x5ab57d5` and `0x2b79ace` follow complete collection.
* The RPC places 40,000,000 and 6.0 at `0x59f7feb..0x59f8000`.
  The high byte of the word at `0x59f801a` is one. It reaches the
  saved mode at +0x7c0 relative to the inner client read, next to the
  state byte at +0x7c1. At `0x59f8ef4..0x59f8f34`, after the frame
  timer, the decoder receives the body, original limit, mode and
  description. At `0x5860e5c` the limit is referenced by a fresh
  reader and the mode passes to `0x4e48760`, which tests it for zero.
  The application-specific decoding branch remains outside this packet.

## Reconstruction and controls

The 40-byte FrameRead record and the saved decompression flag preserve the
observed drop offsets. Retaining the entire plan gave a 238-byte timeout
destructor with different body offsets. With only the flag live, the
timeout, measurement and transfer destructors all compare. Consuming the
codec inside the inner future produced an extra saved drop flag and a
313-byte cleanup. Borrowing the codec for the single invocation recovered
the 302-byte body. The public convenience method still accepts FnOnce.

Stream::read_bytes accepts an alert handler. Standalone read_frame uses
an empty description. This convenience path and the client discard
critical alerts. The client supplies its real description to the progress
printer. Global critical message filtering, deduplication and delivery
remain outside this implementation. The returned error retains its typed
downcast. Synchronous callers sharing TcpError see the same new display.
The deadline implementation is the measured transfer wrapper from the
[earlier packet](../RE-012-node115-client-deadlines/README.md).

The [driver](src/main.rs) retains concrete Tokio future poll and drop
pointers for static inspection. Each comparison covers a complete
original FDE and a complete Rust STT_FUNC. Target addresses are distinct.
The four per-frame timer cleanups and one numeric diagnostic in the listener
reuse the corresponding rebuilt RPC bodies. These are 14 target functions
and nine distinct source bodies. Two additional integer Debug functions
are supporting comparisons only.

| Target role | Entries | Total bytes | Equal before masking |
| --- | --- | ---: | ---: |
| Numeric diagnostic | 0x582a1a0, 0x2600090 | 240 | 202 |
| Client read cleanup | 0x5a45960 | 302 | 279 |
| Transfer, measurement and timeout | 0x5a46730, 0x5a46b70, 0x5a3fbc0 | 778 | 692 |
| RPC header and payload timers | 0x5a47120, 0x5a47790, 0x5a462f0, 0x5a466a0 | 546 | 482 |
| Listener header and payload timers | 0x2aaa0e0, 0x2aaa730, 0x2aa8ca0, 0x2aa91e0 | 546 | 458 |

The 95 four-byte PC-relative fields cover 380 bytes. All 2,032 other
bytes agree. Including support, mutating each unmasked byte rejected
2,826 changes. A one-bit redirect in each of 107 masked fields passed
the byte mask and failed the independent operand check. The replay
checks local callees, slot resolutions, an unwind import, literals and
the three methods in each writer table. Raw [object bytes](rebuilt.hex)
include the negative comparisons too.

Both full polls differ in extent, 6,077 and 5,454 target bytes versus
5,130 rebuilt. The two optional timer helpers are 136 versus 210 and
the program initializer is 331 versus 494. These gaps include helper
inlining and drop paths. Matched callers provide no identity credit for
unmatched callees. Remaining gaps include sampled codec timing, the full
codec, global diagnostics, raw relocations, linked data, unwind tables,
the complete dependency graph and the component denominator. No
milestone change or linked-image claim follows.

## Reproduction

Use the pinned Rust 1.95.0 toolchain and cached dependencies. The [profile](Cargo.toml)
uses ThinLTO, overflow checks and 24 net-utils codegen units. Native
inspection used GNU objdump 2.47 with `-d -Mintel --no-show-raw-insn`
between unwind boundaries. Python 3.14.10 replay reads the ELF directly.

```bash
set -eu
p=research/work-items/RE-012-node115-frame-read
for dir in work/transport115/clean work/transport115/clean2; do
  CARGO_TARGET_DIR="$dir" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --release --offline --locked --manifest-path "$p/Cargo.toml"
  python3 -B "$p/replay.py" "$dir"
done
for opts in '' '--all-features' '--all-features --release'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
```

The [write comparison](../RE-012-node115-chunk-write/replay.py) was
rerun after the input file changed. Its two writer coordinates move from
line 297 to 373. Every saved object byte and every other record field
reproduced. The earlier client and diagnostic probes also reproduced with
their archived inputs. Their surrounding code retains the original
negative comparisons.

## Evidence

- Change types: non-ui
- Test results: [Offline results](validation.txt) cover 45 default tests and 114 all-feature tests in each of debug and release, plus the dedicated release report check. A compressed loopback reply affected another unit test's process-wide totals. Moving the new RPC case to the integration process isolated that fixture.
- Proof of change: Three tests reproduced the old timeout and over-limit messages. Regressions cover the optional header, second chunk deadline, partial EOF, exact threshold, final byte, maximum u32 length, quoted alert, typed error, compressed response and one-shot decoder.
- Runtime logs: [Local excerpts](validation.txt) include paused clocks, in-memory and loopback results, the static build comparisons and scoped Python checks. No captured program was run. No public network or hosted CI was used. The earlier repository-wide test run had 79 failing files as recorded in the [admission packet](../RE-012-node115-admission-diagnostics/validation.txt).
