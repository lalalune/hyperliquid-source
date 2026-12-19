# Tree collection for tree-word120

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-alloc.

Run python3 research/work-items/RE-001-i3929-tree-word120/verify.py
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Compile the [row library](../RE-002-node115-alloc-p03-row-layouts/)
with the workspace jem_abi stand-in, then compile a separate ThinLTO
consumer. This preserves the indirect drift sort call. Resolve the slot
and every other placement. Only the outer layout is inferred.

| Caller site | Constructor | Collector | Sort slot | Resolved sort |
|---|---|---|---|---|
| 0x2dc6857 | 0x23aaf20 | 0x2366070 | 0x64e5528 | 0x4f376f0 |
| 0x2dafec6 | 0x23b1160 | 0x22c5c60 | 0x64e5710 | 0x4f3e060 |

Both allocate 1424-byte nodes and reach 0x1d1e010 and 0x243a630.
Expanding the key from one to three words while shrinking the value
by 16 bytes preserves row size but shifts the tag stores at +173 and
+151. Only the two constructors count. 694/762 raw, 690/690 fixed.
Eighteen placements and 762 mutations.
