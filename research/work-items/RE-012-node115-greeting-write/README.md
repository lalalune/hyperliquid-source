# RE-012 | What does the TCP listener send after an encoding failure?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worktree based on `043140db1f03cf49f10d462436a5f385ad28abb3` with the
[typed reader](../RE-012-node115-async-greeting/README.md) and
[chunk writer](../RE-012-node115-chunk-write/README.md).

The [async writer](../../../src/net-utils/src/tcp/write.rs) submits an
empty, uncompressed frame if either encoding pass returns an error.
The five wire bytes are all zero. The write can still time out or fail.
This is a conditional observation about the error arms. It does not
establish which valid greetings can elicit a codec error. The synchronous
helpers retain their separate API.

## Two send paths

The [replay](replay.py) pins 43 calls, 30 instruction spans, 17
references, five constants, four source locations, the argument
initializer and two error tables in the [records](records.json).
Addresses below are linked VAs. The analysis extends the
[ABCI serialization trace](../RE-017-abci-greeting-115/README.md) and
[listener policy](../RE-012-node115-gossip-listener-replies/README.md).

* At `0x2acec7b` and `0x2ad2c51` the saved mode at owner+0x1278
  moves to Q+0x351. Q is owner+0x1280. The 18-byte description is
  at Q+0, the stream pointer at +0x340, the address of the shared
  handle at +0x348 and the initial state at +0x350. Both call
  `0x2b7a140`. Its dispatch table selects offsets 31, 235, 222 or
  115. State 3 resumes at the nested poll. This skips serialization.
* The shared path calls `0x2700cc0`. A zero mode goes directly to the
  encoder. Nonzero mode uses the Tokio blocking region with a check
  at `0x24531c0`. After sampling elapsed time, only nonzero mode
  forces the same argument cache as the typed read. The implementation
  uses the recovered send_abci flag. The elapsed time and description
  have no established reporting effect on this path.
* At `0x5a64608` the rejection task passes the address of its inline
  greeting at +0x98, the 29-byte description at `0x93acba` and zero
  for both state and mode. Its inlined poll calls `0x58619b0`, then
  `0x4e49fc0` tests the mode. The zero path reaches `0x58238a0`.
  The shared and rejection APIs use the same six-variant
  [wire codec](../../../src/net-utils/src/stream_protocols.rs).
  The [Arc implementation](../../../src/bincode-fork/src/enc.rs)
  forwards the value without serializing reference counts.

## From codec result to frame

The shared path at `0x232b889` follows a pointer and skips 16 bytes.
Its two calls at `0x232b89d` and `0x232b91a` pass the same address.
The inline version calls `0x58200f0` and `0x5820410` without this
adjustment. Each checks tag 8 after each pass. Only successful sizing
reaches allocation. A failed second pass releases any allocated
buffer. Success returns the vector with its actual length. Allocation
failure and excessive capacity have separate diverging paths.

The error arms at `0x2700de7` and `0x5861a56` initialize the result
to capacity zero, pointer one and length zero before dispatching
cleanup for the eight error tags. No error value reaches the outer
poll on this return. At `0x2b7a187` the poll transfers the pointer and
length unconditionally to the frame future. Length zero fails the
compression threshold, leaves R15B zero, and reaches `0x2b7a702` with
R13 zero. The big-endian length and raw flag occupy all five bytes.
At `0x2b7a78c` the empty copy is skipped, then the chunk iterator sees
length five. The existing [owned-frame trace](../RE-012-node115-owned-frame-send/README.md)
connects this iterator to the send operation.

A pending write sets Q+0x350 to 3 and preserves the buffer. The ready
and unwind arms at `0x2b7a1d2` and `0x2b7a24f` check Q+0x338 before
cleaning up the inner write. They then release the encoding at Q+0x10
when allocated. The inlined cleanup at `0x2ad2cc6` checks the same
two states relative to the caller. Cleanup does not retract a prefix
already accepted by the socket.

## Which deadline applies?

At `0x2b7a18b` the tag is zero. At `0x2b7a193` the payload is 60.0.
The same pair appears at `0x5a646be` and `0x5ab354b`. The listener
writer copies this pair to +0x58 and +0x60. At `0x2b7b291` a clear
tag selects 20.0 from `0x459b70` for the chunk. The explicit peer
caller stores tag one and actually uses 60.0.

In the [first build](trial.json) Rust omitted the inactive field of
Option<f64>. The poll was 320 bytes. The [stream](../../../src/net-utils/src/tcp/asynchronous.rs)
now preserves the two words in ChunkTimeout. The [client](../../../src/net-utils/src/tcp/client.rs)
uses this default on the automatic path. The raw branch uses the same
chunk default. The [peer replay](../RE-012-node115-receive-select/README.md)
preserves both historical driver inputs and checks the new caller pair.
The 17-byte initialized store moved both call sites within the previously
unmatched client poll. The [prior client](client-before-greeting.txt) and its 2,934-byte comparison are retained.

## Encoder representation

At `0x2cd6add` the size counter is at +16. At `0x2cd6e29` and
`0x5820459` the vector starts at the same offset. The first trial
with the public three-word Configuration put the writer at +24.
The two complete helpers had the expected lengths, but 240 and
234 bytes outside relocation fields differed. A second trial with
two words wrote the configuration before zeroing the counter.
Seventeen bytes in each body still differed.

The [encoder](../../../src/bincode-fork/src/enc.rs) now carries
a two-word enum internally. The sizing pass and the writing pass
use the same options. Only the unlimited standard case is established
here. The other tag assignments preserve the local API. The layout
test checks both offsets and all combinations of integer format,
byte order, no limit, zero limit and maximum limit. The public
single-pass entry points retain their behavior.

## Complete body comparisons

The [driver](src/main.rs) retains poll and drop addresses for the
concrete futures. [Compiler bytes](rebuilt.hex) are unmodified, one
body per line. Offsets in the records count decoded bytes. Each
extent below is an entire #115 FDE and an entire Rust STT_FUNC.

| Function | VA | Raw equal / bytes | Classification |
| --- | --- | ---: | --- |
| Shared greeting poll | 0x2b7a140 | 281 / 334 | Transport |
| Cancel frame | 0x2ac5520 | 132 / 160 | Rust core |
| Two passes through shared handle | 0x232b860 | 299 / 329 | Transport |
| Two passes over inline value | 0x58238a0 | 296 / 322 | Transport |
| Cancel timed chunk | 0x2aaa460 | 119 / 141 | Rust core |

All 1,114 bytes outside the 43 four-byte PC32, PLT32 and GOTPCREL
fields match. Raw agreement is 1,127/1,286. The replay rejects a
bit flip at each unmasked position, a redirected displacement at
each masked position and each of four corrupted dispatch entries.
The two compiler polls have identical bytes. Only the shared poll
has this standalone target. Local calls follow compiler symbols
to actual rebuilt bodies, including unequal callees. Native GOT
slots and local destinations are checked separately. Source
locations differ. The transport count includes both concrete
in-tree codec specializations once.

The listener write is still 3,027 bytes against 4,755. Both encode
wrappers are 689 bytes against 901 and 383 respectively. The inner
size passes are 1,848 against 817 and 792. The writers are 1,202
against 1,305 and 1,286. Timer cleanup is 210 against 136. All are
retained as negatives. The linked layout, full inner value
representation, runtime calls, error data, unwinding and whole
transport denominator remain open. No identity gate changes.

## Reproduce

Use Rust 1.95.0, LLVM 22.1.2, Python 3.14.10 and GNU objdump 2.47
on Linux x86-64. Disassembly used `-d -Mintel --no-show-raw-insn`
over the selected FDEs. From the repository with cached dependencies
run the following commands.

```sh
p=research/work-items/RE-012-node115-greeting-write
for n in 1 2; do
  CARGO_TARGET_DIR="work/send-$n" RUSTFLAGS=-Csave-temps \
    cargo +1.95.0 rustc --release --offline --locked \
    --manifest-path "$p/Cargo.toml" -- -Ccodegen-units=8
  python3 -B "$p/replay.py" "work/send-$n"
done
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml \
  --features async-tcp --test tcp_greeting_write
for crate in bincode-fork net-utils; do
  cargo +1.95.0 test --offline --locked --manifest-path "src/$crate/Cargo.toml"
  cargo +1.95.0 test --offline --locked --manifest-path "src/$crate/Cargo.toml" --all-features
  cargo +1.95.0 test --offline --locked --manifest-path "src/$crate/Cargo.toml" --all-features --release
done
python3 -B -m unittest tests.test_bincode_fork_115
(cd "$p" && sha256sum -c --quiet MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Offline log](validation.txt) includes the eight focused tests, 45 default and 129 all-feature transport tests and 14 codec tests. All-feature builds ran in debug and release. The [earlier broad run](../RE-012-node115-admission-diagnostics/validation.txt) had failures in 79 of 1,793 files and predates the writer.
- Proof of change: [Synthetic regressions](../../../src/net-utils/tests/tcp_greeting_write.rs) cover both error passes, wrong size predictions, write failure, wire variants, varint boundaries, compression at 1,024 and 1,025, excluded ports, cancellation, cache order and the effective 20-second deadline. The encoder layout regression failed at +24 before the change. [Trial data](trial.json) preserve earlier raw bytes and differences.
- Runtime logs: [Local runs](validation.txt) include independent builds, native replay, earlier packet checks and negative controls. No captured program, chain action, public connection, hosted CI or container run.

The mandatory transport disjointness test stopped at
[the overlap scan](../RE-005-node115-transport-runtime-logic-wave3-byte-matches/verify.py)
with `TypeError: 'int' object is not iterable`. The visor publication
packet supplies `windows` as the integer 7 alongside a list in
`records`. The checker selected the count and could not check the
new transport evidence. The narrow fix verifies that the count
agrees and scans every range in the list. The original evidence
is untouched. Controls cover adjacency, a one-byte overlap and
a count disagreement.

## Update: 0x2b7a290 matched

The [write poll packet](../RE-012-node115-tcp-write-polls/README.md) rebuilds the
4,755-byte timed write 0x2b7a290 with the frame writer inlined, an equal LSDA call-site
table and placed relocation fields. Its window `node115-fp-greeting-write-2b7a290` now uses
that body and keeps the 3,027-byte policy from this packet as `prior_candidate`.
