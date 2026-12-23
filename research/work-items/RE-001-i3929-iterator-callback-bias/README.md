# Why does the callback receive a pointer behind the cursor?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x5bd5080 the cursor advances 184 bytes before checking
a table pointer 72 bytes behind it. The table is therefore
at row+112. Slot +32 receives row+136 and two words at
row+120 and row+128. The optional field at row+48 is
tested afterward, including on callback failure.

The remaining loop starts with the advanced cursor.
Both allocation releases multiply capacity by 184.
The Rust model assumes valid table pointers when present
and a valid owning iterator. The concrete callback remains
indirect. Trace table assignments at row+112 to identify it.

Run python3 research/work-items/RE-001-i3929-iterator-callback-bias/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 247/274 raw, 242/242 fixed, 8 placements
and 274 mutations. No captured code runs.

Registry note (2026-12-23). RE-002-i11389-p20-genesis-intoiter registers 0x5bd5080, so this packet's shard is empty.
verify.py still compares and records the function, requires the registered window to
have the same extent and target body, and adds no second window.
