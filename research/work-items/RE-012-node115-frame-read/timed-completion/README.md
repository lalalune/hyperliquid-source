# RE-012 #3911 | When do RPC and listener reads commit codec time?

Transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base e19a013265f8c978e5ea93cdf8d22cb8589f9330. Static ELF VAs.

## Evidence

- Change types: non-ui
- Test results: Eight receiver and eight integrated Rust tests passed. Rejected reversed lengths, absolute difference and whole-second truncation plus 843 one-bit corruptions across two pinned slices.
- Proof of change: [Receiver](../../../../src/node115-owned-tcp-receive/src/lib.rs) now delivers a successful decode to a timed callback. [Replay](replay.py) links the actual LZ4 decode and [recorder source](../../RE-012-node115-lz4-timing/sampler-placement/sample.rs) with deterministic [observer boundaries](boundary.rs) and draw. It verifies the previous receiver prefix hash and runs the previous completion tests unchanged. [Results](results.json) include the live source digest and target spans.
- Runtime logs: [Offline checks](offline.log). Independent Rust only. No captured code execution, sockets or clock service.

## Reproduce

Prepare both locked dependency builds in [getter placement](../../RE-012-node115-registry-keys/getter-placement/README.md#reproduce).
Run from root with Python 3.12, GNU objcopy and rustc 1.95.0. Build flags
are in replay.py. Only ignored work/timed3911 and packet results are written
by the replay. Test timings and whole executable hashes can vary.

```bash
p=research/work-items/RE-012-node115-frame-read/timed-completion
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" work/g3911a work/g3911b
cargo +1.95.0 test --offline --locked --manifest-path src/node115-owned-tcp-receive/Cargo.toml
```

## Observations and limits

The [previous edges](../owned-completion/) pin the decode success jumps.
Within 0x5ab57a7..0x5ab5954 and 0x2b79aa3..0x2b79c41 the first clock
precedes decode, while only success reaches 0x5ab58a9 or 0x2b79b99.
Both subtract through 0x5c84210. A nonzero result tag skips conversion
with zero in xmm1. The success path converts unsigned seconds via split
words and adds nanoseconds divided by 1e9. A Duration cannot reach
the infinity guard. Each call passes stream+32, actual length and wire
length to 0x47855c0. The host supplies readings from one common origin.

[Cases](check.rs) include a declared nine bytes decoding to one, skipped
selection with charged totals, shared port entries, backwards readings,
a fractional borrow, unsigned high bit, all plain flags and a failed full
chunk with progress before timing. The callback is opt-in. No native
socket scheduling, RNG, observer aggregation or complete reader equivalence
is claimed. The two test ELFs differ outside identical .text sections.
No target alignment, masks, registration or gate requested. Next isolate
the 0x47649a0 growth cleanup for the shared timing table.
