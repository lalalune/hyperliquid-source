# Which result variants own a header vector?

RE-001 #3929. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Only [0x300c100, 0x300c221) is registered.

The caller at 0x30530a0 passes rsp at +1840, rsp+32 at +1855 and
rsp at +1883. A first byte of 9 selects the vector. The loop begins
at data+88 and retains the next address 768 bytes ahead across an
indirect call via slot +32. Both normal and unwind paths scale
capacity by 256 then three. The indirect callback remains unknown.

| Tags | Local offset | Action |
| --- | ---: | --- |
| 0, 1 | 107 | Pass the address of the +8 field to 0x3025e80 |
| 2, 3, 4 | 190 | Return |
| 5, 6 | 155 | Free a nonempty allocation |
| 7, 8 | 190 | Return via the bounds check |

The [Rust layout probe](probe.rs) models the nine error cases and
uses an opaque destructor for the I/O payload. Variant labels are
hypotheses. The compiler table has seven PC-relative relocations.
Subtracting each entry offset from its addend gives exactly the
targets obtained from signed words relative to 0x656b34.

[Replay](verify.py) checks the three callers, both tables, seven
wrong-case controls, six placements and all 289 single-byte changes.
Raw equality is 266/289 and fixed equality is 265/265.
Run python3 research/work-items/RE-001-i3929-header-result-table/verify.py
from the root with Rust 1.95.0 for Linux x86-64. No captured code
runs. Next identify which producer initializes the callback table.
