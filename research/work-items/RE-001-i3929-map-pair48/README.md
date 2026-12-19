# Map iterator cleanup for 48-byte pairs

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core.

Run `python3 research/work-items/RE-001-i3929-map-pair48/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Compile the [iterator probe](../RE-001-node115-map-iterator-cleanup/)
with five value words plus a word key and the workspace jem_abi
allocator stand-in. Only the stride is inferred.

0x34aaa5e, 0x3d76462 and 0x3d764fd call 0x3d63000. The iterator
advances 56 bytes and selects its representation at +24. The shift
by four followed by multiplication by three frees 48-byte pairs.
The 96-byte control at 0x2824aa0 differs at +217. The tree step
at 0x3904b80 is also called by the unwind helper at 0x3d55a00.

389/417 raw, 389/389 fixed. Bind all seven placements including
three release edges and test one bit flip per byte. Only the
417-byte caller receives credit.
