# RE-005 #3907 · Do both RPC decoders produce the formatter's tag 5 record?

Serialization with transport caller, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 85c1d483ea46ebbc7cdd7a51916194c0f7929d2c.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0.
Only independent Rust probes execute. The harness reuses the adjacent
variant-range sink and nonzero-display ELF comparison.

    set -eu
    p=research/work-items/RE-005-node115-serialization-behavior-emulation/rpc-tag-output
    bash "$p/build.sh"
    python3 -B "$p/replay.py" work/i3907/rpc-{a,b}/probe >work/i3907/rpc.log
    cmp "$p/offline.log" work/i3907/rpc.log
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --target-dir work/i3907/test
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: variant-range supplied synthetic Result fields. Here the
32 bytes come directly from static interpretation of two compiled parents.
The request FDE [0x5aac6a0,0x5aac7b7) returns the error at +0. The response
[0x5aac7c0,0x5aacc22) stores outer qword 5 and returns the error at +8.
ELF VA calls 0x5aac6b2 and 0x5aac7d5 both resolve to 0x5821150.
Its short path at 0x58211f0 uses RELATIVE 0x64e7f70 to 0x5822490.
The two names at 0x4519b0 and 0x93c571 share range 0..=2 at 0x456bb0.
Padding filled with a5 carries no meaning.

Runtime logs: [offline.log](offline.log) records FDE hashes, visited
instructions, referent bytes and traces. Columns give response flag,
wire hex, mode (Debug, pretty Debug, Display, alternate Display),
one-based failed write or zero, remaining length, charged bytes,
failure bit and string/character writes in hex. Limit 32, initial charge 0.

## Implementation and comparison

Test results: 143 crate tests passed. Both byte-identical release probes
matched 240/240 rows across 12 inputs including widened tags, trailing
bytes, u32 maximum and first, middle, last and one-past write failures.
Shifting the request name and shortening the response name independently
change the trace. All four existing compiled producer/reader bodies
(1,937 bytes) and 14 formatter-side bodies (8,161 bytes) compare raw
without masks. No new Rust code identity is inferred from probe builds.

## Results and limitations

This establishes record compatibility by composition. No physical call
from either parent to Debug is claimed. The terminal writer is modeled.
No registration or milestone change. Next check nested response errors
whose records are assembled via different stores.
