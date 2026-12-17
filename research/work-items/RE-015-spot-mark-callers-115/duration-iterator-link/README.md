# RE-015 #3909 Duration demotion iterator identity

Component constants. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b9bc249ae6147295583ade81c74f2b8463f5d873.

## Evidence

Change types: non-ui

Proof of change: duration-demotion-link's 16-unit ThinLTO iterator
was 958 bytes. Two units with the identical MIT Rust probe place the
iterator in the collector object as a local 938-byte definition.
All five collector PLT32 references name that section, including
cleanup calls. This connects both duration demotion paths to the
registered iterator using the same enum key as the collector.
The existing RE-002 layout comparison used a two-word array key.

At ELF VA 0x39109c0, length at +64 controls exhaustion. The node
length load at +0x21a and sized releases are consistent with 11
48-byte entries plus metadata. Both unwrap paths carry navigate.rs
at 0x43a956, with distinct line/column pairs 600/48 and 198/39.
The section change correlates with partitioning. The responsible
optimizer pass and the original type and profile remain unknown.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7 detail, binutils 2.42,
rustc 1.95.0. From root with work/ present. Static object emission
only, no captured execution or allocator invocation.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115
python3 -B "$p/duration-demotion-link/replay.py" | cmp - "$p/duration-demotion-link/offline.log"
q=$p/duration-iterator-link
python3 -B "$q/verify.py" | cmp - "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
~~~

## Implementation and comparison

Runtime logs: offline.log records hashes, commands, FDEs, caller
slices, symbols, raw disassembly, relocation data and JSON counts.
Two clean builds from demote.rs and collector.rs use sysroot alloc
(MIT OR Apache-2.0). Place S-4-P at observed addresses without
masks and verify GOT slots, unwind PLT and panic record contents.

Test results: 14 codec tests passed. Complete FDEs at 0x3dac1e0,
0x43bd910 and 0x39109c0 measure 753, 142 and 938 bytes. Raw
differences 54, 12 and 32 become zero after 25 fields. Reject
1,833 byte flips, 25 wrong fields and three truncations.

## Results and limitations

Keep node115-rust-tls-rt-rust-alloc-39109c0. Attach shared-build
evidence to the pending 0x3dac1e0 proposal. No duplicate coverage,
gate, allocator internals or exception-table claim. Next check
whether the promotion path admits shared row collection and sorting.
