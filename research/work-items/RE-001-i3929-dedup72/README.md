# Sorted iterator with a 72-byte pending row

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core.

Run `python3 research/work-items/RE-001-i3929-dedup72/verify.py`
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Compile the [next layouts](../RE-002-node115-alloc-p03-next-layouts/)
with a two-word outer key and 48-byte inner pairs using the workspace
jem_abi stand-in. These are layout models.

0x35656af and 0x3565b1b reach 0x34ac270. Its +72 iterator offset
matches the step in 0x3d60330. The unwind call at +209 resolves to
0x34a8aa0, the nested option. Both functions and the iterator use the
tree step at 0x3904b80. The 56-byte control at 0x34aaa50 fails at
+13, +22, +57, +66, +70 and +121. Count only the two rebuilt guards.

386/415 raw, 383/383 fixed. Eight placements and 415 mutations.
