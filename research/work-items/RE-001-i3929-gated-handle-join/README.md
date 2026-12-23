# Can a failed state gate skip the handle choice?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x5a45c10 three successive tests at +3664, +3648
and +3640 skip only the nested work. The inner choices
pass +248 or +1368 to one helper, or call on +2448
and clear +3625. Even a skip of all three gates leads
to the handle at +8.

Both selector reads use the base byte. Nonzero takes
the slow slot resolving to 0x5ce8da0. Zero instead uses
0x5ce86d0. Both end with the field at +16. The probe
keeps the two handle types distinct. Follow the two
slow helpers to test whether their payloads differ.

Run python3 research/work-items/RE-001-i3929-gated-handle-join/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 203/234 raw, 194/194 fixed, 10 placements
and 234 mutations. No captured code runs.
