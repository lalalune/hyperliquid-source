# Nested option cleanup with an unsigned tag guard

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core.

| Incoming call | Cleanup | Tree iterator helper | Single option control |
|---|---|---|---|
| 0x2bb5280 | 0x2c8c520 | 0x2444fa0 | 0x2780be0 |
| 0x549117b | 0x5628210 | 0x51e06d0 | 0x5639000 |

Run `python3 research/work-items/RE-001-i3929-nested-option/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Add an outer Option to the N1 case of the
[drop probe](../RE-002-node115-rust-core-drop-glue/probe/main.rs)
and compile without linking. Each model checks the tag against 2.
The added option makes the skip branch unsigned greater or equal.
The single option uses equality and fails at +4 with both destinations
unchanged. This explains the guard without claiming the original type.

The map at +176 selects a 40-byte ring cleanup through 0x64df4a0
or a registered 938-byte tree iterator helper. Only the two cleanup
functions count. 359/374 raw and 358/358 fixed. Check four placements
and a one-bit mutation at each offset.
