# Tree collection for tree-string112

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-alloc.

Run python3 research/work-items/RE-001-i3929-tree-string112/verify.py
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Compile the [row library](../RE-002-node115-alloc-p03-row-layouts/)
with the workspace jem_abi stand-in, then compile a separate ThinLTO
consumer. This preserves the indirect drift sort call. Resolve the slot
and every other placement. Only the outer layout is inferred.

0x4dc5829 calls 0x51586d0. A 20-byte key and 112-byte value yield
a 1464-byte node. Sorting goes through 0x64eba58 to 0x4f3afe0.
Moving the String behind two words while preserving the total width
moves the scratch location from +88 to +104. The control fails at +194.
383/416 raw, 380/380 fixed. Nine placements and 416 mutations.
