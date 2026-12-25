# Which tail runs after indirect header cleanup?

RE-001 #3929. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Two 80-byte FDEs only.

| Entry | Caller + decimal offset | Stack argument | Tail | Nested call at tail+48 |
| --- | --- | --- | --- | --- |
| 0x2de6d90 | 0x29a6b90 +12438 | rsp+0xd58 | 0x2de7700 | 0x23001a0 |
| 0x57db540 | 0x5601e50 +15600 | rsp+0xc80 | 0x57db6f0 | 0x5b11010 |
| 0x57db540 | 0x5605ee0 +15242 | rsp+0xc60 | 0x57db6f0 | 0x5b11010 |

The header dispatch uses the table at +64, slot +32, passing the
address at +88 and words at +72 and +80. The normal path jumps to
the tail with base+768. The landing pad calls the same tail on that
address before resuming unwind. Both 429-byte tail bodies dispatch
indirectly at +140 and +287. Their first direct calls distinguish them.

[Independent Rust](probe.rs) models only the observed interface.
The tail is opaque and its size and concrete type remain unknown.
Swapping placements preserves fixed equality but changes the first
two targets. [Records](records.json) cover eight relocation fields,
all 160 one-byte mutations and caller argument checks. Raw equality
is 138/160 and fixed equality is 128/128.

Run python3 research/work-items/RE-001-i3929-header-tail-release/verify.py
from the repository root with Rust 1.95.0 and the Linux target installed.
No captured code runs. Next trace the table initializer to identify
the indirect callback.
