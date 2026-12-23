# RE-012 #3911 | Compressed short tail and input reporter ordering

Transport, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Rechecked on b7ea1963d4d23c489f9770ad7a315e2ce60c8ac5. The previous
FrameReader exposed progress and final counts separately. before.log records
the missing API with the incoming test. src/node115-frame-stream/src/lib.rs
now exposes synchronous ReadEvent values via feed_with_events while preserving
feed_with_progress. tests/compressed_order.rs checks both polls and leaves a
sentinel byte for the caller.

## Observation and interpretation

static.log covers ELF VAs [0x5ab56b8,0x5ab5954) and [0x2b799ba,0x2b79c41).
replay.log gives exact FDE bounds and relative relocation destinations.
The RPC and listener polls call the progress sink via 0x64e0ae8, then
0x477f8c0 via 0x64e7790 at 0x5ab57d5 and 0x2b79ace. Only successful
transforms reach 0x47855c0 through 0x64e7798 at 0x5ab594e and 0x2b79c3b.
RDI points to the input reporter at +32. RSI carries actual output length,
RDX the full encoded size including capacity. Replacing the RSI source
at 0x5ab5946 or 0x2b79c33 with r10 in interpreter memory changes that count
to 1 while leaving the recovered payload intact in both controls.

The body is a literal block with capacity 4000001 and actual length 3984371.
At 4000000 bytes both readers print progress and suspend on a one-byte read.
The last byte triggers progress before decode even for capacity 4000011
against maximum 4000010 and for a zero match offset (target error 3).
Both readers agree on all three cases, six scripts in total. Rust checks
those three event sequences, failure classes, counts and terminal silence.

## Reproduce

Run at repository root using the versions in static.log and the existing lock.

```sh
set -eo pipefail
p=research/work-items/RE-012-i3911-frame-reader-replay/compressed-order
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/static.sh" | diff - "$p/static.log"
python3 "$p/replay.py" | diff - "$p/replay.log"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-frame-stream/Cargo.toml
```

17 Rust tests passed. tests.log omits the workspace prefix. The parent
interpreter and scripted boundaries apply with a 12 MiB heap, initialized
program name, zero time storage, and progress and reporter call interception.
No captured execution. No native formatting, timing, reporter internals,
allocator equivalence, compiled comparison, masks, registrations or gate claim.
Next question is read completion versus timer expiry across chunk boundaries.
