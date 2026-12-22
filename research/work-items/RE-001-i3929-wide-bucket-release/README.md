# RE-001 #3929 · Recovering the #115 wide bucket release

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

The previously unidentified layout near 0x188e6b0 suggests a map
cleanup. The new FDE at 0x30163f0 multiplies capacity by 232 at
+156 and +239. These are the ordinary and unwind deallocations.
A bucket with a 20-byte key, 200-byte plain value, alignment and
one hash word reproduces this code. That does not identify the key
or value. Check the parent's insertions to narrow the layout further.

The four calls from 0x3292600 are 0x3292d94, 0x3292f3e, 0x3292f50
and 0x3292f6e. The seven signed entries at 0x657b80 select offsets
57, 57, 191, 191, 191, 165 and 165. The first arm advances the
receiver by 16 and transfers to 0x3025e80. Using the body from
0x188e6b0 as a control leaves fixed differences at +58 and +59.
Two overflow sites reference hashbrown raw/mod.rs lines 2489 and 169.

Run `python3 research/work-items/RE-001-i3929-wide-bucket-release/verify.py`
from the indexed root. The locked offline Rust 1.95.0 probe uses the
state decoder's hashbrown feature set, ThinLTO, 16 codegen units
and a no-op linker. V0 crate IDs, anonymous constant hashes and LLVM
suffixes are omitted from labels. Unplaced compiler output agrees at
228/262 raw bytes and all 226 fixed bytes. Resolve nine operands and
mutate every byte. No captured executable runs.
