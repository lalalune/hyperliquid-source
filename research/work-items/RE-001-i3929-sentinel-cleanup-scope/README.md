# Does the sentinel skip one field or the whole pair?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

0x23020f0 and 0x2327150 call 0x230ca00. The overflow
branch at +13 checks the word at offset 24. A sentinel
skips 0x2313280 and goes straight to cleanup at the base.
Both the normal jump and landing call reach 0x22fdb10.

0x447edf0 calls 0x44df440. Here the first word controls
both fields. Overflow returns immediately. Otherwise the
first call reaches 0x44e0cd0. Both exits pass the address
at offset 224 to 0x44e3970.

The [probe](probe.rs) puts the first check inside a Drop
implementation and the second around a manually held pair.
It models the displacement and cleanup boundaries only.
The sizes beyond the last addressed fields are placeholders.
Next identify which constructors store the high-bit sentinel.

Run python3 research/work-items/RE-001-i3929-sentinel-cleanup-scope/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 115/145 raw, 105/105 fixed, ten placements
and 145 mutations. No captured code runs.
