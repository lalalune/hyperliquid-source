# Deque insertion for 64-byte rows

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-alloc.

Run python3 research/work-items/RE-001-i3929-ring-insert64/verify.py
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Compile two cases from the
[row library](../RE-002-node115-alloc-p03-row-layouts/) and a separate
ThinLTO consumer with jem_abi. The types represent layout only.
Both wrap directions call the same helper within each function.
Check the bounds message, vec_deque/mod.rs line 2431 column 9
and both panic slots. Only complete insertion functions count.

0x5ad04c0 calls 0x57eec30. The wrap helper at 0x580f210 and
the grow helper at 0x57fcc60 both shift by six. The unwind path
advances over the first word before calling 0x57e4580.
278/307 raw, 271/271 fixed. Nine placements and 307 mutations.
