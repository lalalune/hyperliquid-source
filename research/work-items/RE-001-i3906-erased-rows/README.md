# RE-001 · Two erased row widths in one destructor

Foundation / rust-alloc, #3906. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [tree cleanup trace](../RE-001-tree-cleanup-3937f60/README.md)
identifies the caller at 0x4357650. Two later fields share a single
row cleanup despite different strides.

| Field | Normal path | Unwind path | Row loop |
|---|---|---|---|
| +0x720 | 0x4357773 | 0x435788a | 0x3da6ec0 |
| +0x6f0 | inline test then 0x435778c | 0x4357896 | 0x3da61b0 |

The first pair of calls reaches 0x4356b00. It frees capacity times 72
and then drops a tree at +24 even if row cleanup fails. The second
field has a presence test and vector at +8. Its out-of-line cleanup
0x4356650 scales capacity by 48. Both 235-byte row loops consult the
dynamic drop pointer, size and alignment and call 0x3d86660 on unwind.
That 130-byte helper also matches for both instantiations.

Swapping the operands of the equivalent unsigned layout comparison
changes offsets 101, 105, 162 and 164 in each loop. The compiler reverses
CMP and selects the corresponding conditional moves. Only the matching
build supplies bytes. The optional wrapper, tree wrapper and 72-byte
loop contribute 390/454 raw and 390/390 outside 16 checked fields.
The 48-byte loop, shared helper and tree already have records. The local
tree is 845 bytes against 849. Dynamic payload types remain unknown.

From the repository root with the pinned FDE index, Capstone 5.0.7 and
Rust 1.95.0 for x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-001-i3906-erased-rows/verify.py
    python3 -m unittest discover -s tests -p test_erased_rows_115.py

Replay compiles both variants and checks every single-byte mutation
against comparison and edge resolution. No captured code runs.
