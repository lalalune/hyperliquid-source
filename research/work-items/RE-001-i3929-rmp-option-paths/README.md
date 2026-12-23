# How do P and b distinguish an absent MessagePack value?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

* P at 0x260dd10. Parent 0x25dbb90 loads ecx from +220 at +662,
  sets edx to one at +677 and calls at +682. The entry checks
  edx at +81, zero extends ecx and calls write_uint at +93.
  The alternative writes nil at +145. This parent selects present.
* P at 0x44fc950 and 0x520c580. Parents 0x4499aa0 and 0x5194630
  call at +700 and +677 after the same load and presence setup.
  These entries use +92 for write_uint and +144 for nil.
  The by-value model matches both. The source ownership is inferred.
* b at 0x260f310. Parent 0x25dca10 forms a pointer at +88 and
  calls at +776. The entry compares zero with the leading word
  and jumps on no overflow. The minimum signed word selects nil
  at +96. The present path tail-jumps at +131 to 0x2d44520,
  previously identified in the [action serializers](../RE-010-alt-action-serializers/comparison.json).

The [probe](probe.rs) borrows a MessagePack compound and models
an optional u32 and a borrowed optional record with a String niche.
Consuming the compound yields 322 bytes for P versus 316 when borrowed.
Only the four field bodies receive coverage. Neither the exact builder
layout nor a domain interpretation of P follows. Changing either
key's case fails the fixed-byte check. Next verify reader defaults
for a missing key versus an explicit nil.

Run python3 research/work-items/RE-001-i3929-rmp-option-paths/verify.py
from the root with Rust 1.95.0 for Linux x86-64. The offline build
uses ThinLTO and inline threshold 450. [Records](records.json)
show 1166/1225 raw, 1161/1161 fixed, 16 placements and 1225 mutations.
No captured code runs.
