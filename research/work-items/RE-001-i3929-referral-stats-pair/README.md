# RE-001 #3929 · MessagePack pair at 0x2292b00

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. Static comparison only.

Run `python3 research/work-items/RE-001-i3929-referral-stats-pair/verify.py`
from the repository root. Use the [p19 g2 group](../RE-002-node115-p19-l1map-rmp-encoders/harness/g2/)
with its first value replaced by the existing [stats model](../RE-006-i3921-referrer-cum-stats-rmp/harness/types/).
The probe retains the group with the sized allocator shim. Build locked
and offline with rustc +1.95.0, x86_64-unknown-linux-gnu, ThinLTO and 16
codegen units. The final crate uses LLVM inline threshold 275 with a no-op
linker. With the default threshold the stats tuple occupied 579 bytes.
Records strip legacy Rust symbol hashes.

The shared harness pins rmp 0.8.15 since 006d790953, so this build does too. The
bodies and records are byte-identical to those of the earlier rmp 0.8.14 build.

The complete 291-byte FDE is called at 0x22230de, 0x2243e0b and 0x2243ea5.
One path passes length two to the array writer and the other emits 0x92.
Check all five destinations against the registry.

| Field offset | Destination | Role |
| --- | --- | --- |
| 55 | 0x25e7c10 | array length |
| 116 | 0x25e9f10 | unsigned integer |
| 143 | 0x273b790 | referral cumulative stats |
| 203 | 0x22999e0 | tuple end |
| 278 | 0x231e050 | reserve |

The W2b record generates the same unplaced bytes, but the third compiler
reference names W2b. The registered stats writer distinguishes these
cases. No original Rust type name is inferred. 277 bytes agree before
placement including all 271 fixed bytes. A one-bit flip in each byte
must break the fixed comparison or change a resolved call.
