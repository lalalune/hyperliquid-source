# How do the neighboring entries distinguish their shared helper calls?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The three-entry sequence beginning at 0x6452498 reappears
at 0x64524e0. The preceding slot at 0x64524d8 leads to a
different direct tail. Its target checks the remaining
span before calling with ecx cleared. The shared entry
instead reaches a call with ecx set to one.

Both calls use the same relocated slot and both read
the result byte at stack offset nine. The probe models
register forwarding only. Since each entry fixes just
the jump opcode, the slot layout and child call sites
are checked separately.

Run python3 research/work-items/RE-001-i3929-paired-slot-call-modes/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 2/10 raw, 2/2 fixed, 2 placements
and 10 mutations. No captured code runs.
