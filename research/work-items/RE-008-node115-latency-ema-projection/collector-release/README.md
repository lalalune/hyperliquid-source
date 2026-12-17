# RE-001 #3906 Foundation utilities — who owns the projected rows?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at c1b791b530a543ca7899662b9eb6190b2e457065.

## Evidence

Change types: non-ui

Proof of change: The earlier producer stopped at the opaque rows argument.
The only direct references to these two cleanup functions within .text
are calls from the consumer FDE 0x4e3dfb0..0x4e3e226 at 0x4e3e201
and 0x4e3e213 respectively. Both precede unwind resume. The second
receives rsp+128 and reads capacity at +16, consistent with the rows
copied to rsp+144 after a 12-byte field and alignment padding. The first
reads capacity directly. E8/E9 scan and Capstone decode from FDE starts
do not rule out computed references.

Both negate capacity. Overflow selects a tree tail call at 0x5246190
with the payload following the sentinel. Otherwise the carry flag
distinguishes nonzero capacity, releasing capacity times 32 bytes with
flag zero through slot 0x64df4a0 (RELATIVE 0x635de30). Zero returns.
The independent Rust object uses the crate Row, VecDeque, a separately
dropped map and a compile-only allocator interface. No probe linking,
captured execution or claim for the allocator or tree implementation.

## Reproduce

Test results: [offline.log](offline.log) records GNU tools, Python,
Capstone, Rust versions, full VA disassembly, relocation tables, two
identical scheduled builds and the generic comparison. From repo root

~~~sh
p=research/work-items/RE-008-node115-latency-ema-projection/collector-release
s=src/node115-latency-ema-projection
python3 -B "$p/check.py" | diff - "$p/offline.log"
rustfmt --edition 2021 --check "$s/release.rs"
cargo test --locked --offline --manifest-path "$s/Cargo.toml" -- --test-threads=1
python3 -B tests/test_node115_latency_ema_projection.py
~~~

Runtime logs: [tests.log](tests.log) records 17 passing crate tests.
Six Python tests passed. Combined-tree make verify reported a packet
digest mismatch for src/node115-risk-candidate-scan/lib.rs and
make catalogue-check reported stale README.md on this base.

## Proposed registrations

| ELF VA range | Raw equal | Generic placed | znver3 placed |
| --- | ---: | ---: | ---: |
| 0x4e4ea10..0x4e4ea37 | 32/39 | 33/39 | 39/39 |
| 0x4e4f740..0x4e4f768 | 33/40 | 34/40 | 40/40 |

Only PLT32 and GOTPCREL operands resolved as destination minus next PC.
No masks. The generic CPU reverses pointer load and size shift. The
matching schedule does not identify the original CPU. Four wrong edges
and 79 one-bit changes rejected. Classify as compiler-generated drop
glue for inferred application layouts. No full gate requested. Next
resolve the normal path's writer dispatch and retained metadata.
