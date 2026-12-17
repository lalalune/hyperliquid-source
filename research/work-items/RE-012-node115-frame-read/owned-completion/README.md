# RE-012 #3911 | When does an owned TCP read report progress and run LZ4?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4f675e344e2979ee71d16a254ef355a2324ff31b. ELF VAs.

## Evidence

- Change types: non-ui
- Proof of change: [Owned receiver](../../../../src/node115-owned-tcp-receive/src/lib.rs) previously returned wire bytes and a flag and lost the original limit. The new step_frame retains the limit and drives progress, decode and success reporting. Existing step still delivers raw bytes.
- Test results: [Four caller tests](check.rs) and four crate regressions passed. Two identical optimized test builds. All 256 markers, partial and pending reads, timeout, exact threshold, a short tail, over-capacity and malformed blocks covered. Three wrong Rust variants failed targeted tests.
- Runtime logs: [Offline checks](offline.log). Only independent Rust ran. No captured execution, sockets or clock sampling.

## Reproduce

From repository root, Python 3.12, rustc 1.95.0, Linux x86-64.
The replay builds the current local frame plan and decoder with edition
2021 and the receiver and test with edition 2024, all with -O. No new
Cargo dependencies. The existing locked crate tests run separately.

```bash
p=research/work-items/RE-012-node115-frame-read/owned-completion
python3 -B "$p/replay.py"
cargo +1.95.0 test --locked --offline --manifest-path src/node115-owned-tcp-receive/Cargo.toml -- --test-threads=1
cargo +1.95.0 fmt --check --manifest-path src/node115-owned-tcp-receive/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observation and implementation

[Results](results.json) bind the source digests, complete FDE hashes
and 25 selected spans to the node. The first ten anchors reuse the
[parent analysis](../README.md). All 532 individual byte changes
fail exact comparison. No normalization or new byte registration.

Both reads save the maximum at +40 and flag equality at +80. After
a successful chunk the cumulative cursor at +120 reaches the unsigned
comparison at 0x5ab555d or 0x2b79856. Only below 4,000,000 skips the
diagnostic. Remaining length is checked afterward. Thus a partial
event never repeats an earlier report, and a completed short tail
above threshold reports before decoding. The five header bytes do
not count. At 0x5ab57a7 and 0x2b79aa3 a clear flag bypasses the codec.
The set branch loads RCX from +40 and RSI/RDX from +104/+112.
Both calls resolve via 0x64e7790 to 0x477f8c0.

Success branches at 0x5ab57f8 and 0x2b79aeb load the returned length
into R14 or R15. The wire length is saved at stack +8. At 0x5ab594e
and 0x2b79c3b these feed RSI and RDX through 0x64e7798 to 0x47855c0,
which adds them to separate counters and increments a third. The
test with six wire bytes, capacity nine and actual output one separates
all three sizes. Mutations use a strict threshold, clamp the maximum
to wire length or substitute wire length for output length.

Report callbacks expose logical effects. Timing, atomicity, formatting,
native errors, allocator and scheduling remain outside this API.
The decoder is supplied by the caller and exercised here with the
existing size-prefixed implementation. No full poll or gate claim.
Next compare the timing sampler after the three counter updates.
