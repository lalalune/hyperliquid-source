# Deque insertion for 88-byte rows

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-alloc.

Run python3 research/work-items/RE-001-i3929-ring-insert88/verify.py
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Compile two cases from the
[row library](../RE-002-node115-alloc-p03-row-layouts/) and a separate
ThinLTO consumer with jem_abi. The types represent layout only.
Both wrap directions call the same helper within each function.
Check the bounds message, vec_deque/mod.rs line 2431 column 9
and both panic slots. Only complete insertion functions count.

| Call | Insertion | Wrap | Cleanup |
|---|---|---|---|
| 0x2cf94aa | 0x24bc590 | 0x24dd6d0 | 0x24ab500 |
| 0x3cda80f | 0x454df90 | 0x457a110 | 0x452cbc0 |
| 0x4d53096 | 0x57ee210 | 0x58135b0 | 0x57d8230 |

Each wrap helper multiplies by 88 at +86. Growth via 0x64e5d68
reaches 0x4560fc0 and uses the same multiplier at +84.
839/936 raw, 828/828 fixed. 27 placements and 936 mutations.
