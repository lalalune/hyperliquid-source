# RE-001 #3929 · Paired map cleanup on normal and unwind paths

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

What ties the landing pad at 0x3004c90 to the normal bucket loop?
The ordinary element call at +208 and cleanup call at +367 both
reach 0x3d823c0. The bucket cursor advances by 0xa0. Both exits
shift capacity by five and the ordinary release then multiplies by
five with LEA. The vector cleanup at +322 calls 0x3008e80.
Two panic-in-cleanup slots resolve to 0x1680cab. The probe models
two maps inside each value, following the layout in the
[state decoder](../RE-008-alt-state-type-decoders/). It does not
identify the original key types or prove the child functions.

The two callers at 0x313a840 and 0x3210c30 contribute eight calls.
The table at 0x656194 selects offsets 63, 63, 271, 271, 271, 236
and 236, also checked against seven object table relocations.
At +63 the error path advances by 16 before jumping to 0x3025e80.
The comparison against 0x187d2a0 instead fails at +64 and +65.
The next step is to compare the two inner map releases in 0x3d823c0.

Run `python3 research/work-items/RE-001-i3929-linked-map-unwind/verify.py`
from the root with the indexed target. Build offline with Rust 1.95.0,
ThinLTO, 16 codegen units and a no-op linker. Symbol labels discard
v0 crate IDs, LLVM suffixes and anonymous constant hashes.
The unplaced compiler section agrees at 364 of 415 raw bytes and
all 359 fixed bytes. Resolve fourteen four-byte fields separately.
Flipping one bit in each byte must change a destination or a fixed
byte. No captured executable runs.
