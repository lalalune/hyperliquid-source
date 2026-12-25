# Why does the image have one more tail call than the probe?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x5a5b750 states zero and three retain the count at
+32 followed by the field at +40. On a nested failure,
the flag at +5265 is cleared before the count work.
The landing path at +199 branches to +219 for a live
count. A final count instead calls through 0x64e7208
then falls through to the same +219.

The compiler uses a two-byte jump at +219 to a shared
block at +229. The image has a fourteen-byte sequence
there, adjusting the base, passing it, calling 0x5a51a80
and jumping to resume. The block also occurs at +241.
The verifier follows both copies and the separate third
call at +285. It checks each decoded instruction from
entry and explicit landing roots, without inferring
exception table routing. Check the exception table next.

Run python3 research/work-items/RE-001-i3929-duplicated-landing-tail/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) retain the complete source and target
hashes, twelve compiler relocations and the instruction mapping.
Three mutations redirect the target calls independently. The
292-byte source and 304-byte target remain unmatched without
a shared relocation mask. No captured code runs.
