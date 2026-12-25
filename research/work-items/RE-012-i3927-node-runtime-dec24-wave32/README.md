# RE-012 #3927, dec24 wave 32: addresses of a set of keys, collected into a vector (1 FDE, 1,052 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x3d6dc40` (1,052 bytes) equals one compiled function outside the relocation fields, over its complete
  `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `padding`: the unwind program is the same and only the
  alignment bytes at the end of the record differ.
- The function is std's `Vec::from_iter` with a first-party closure inlined twice, so it is tagged `rust-alloc` under node-runtime.
  Its three callers (`0x2adce40`, `0x2b41b70`, `0x2cc1120`) are open node-runtime functions.

## Observed

- The iterator has 0x48 bytes and is advanced by `0x37c5980`, matched before as the iterator of a tree with 20-byte keys.
  The word behind it is the closure's only capture, a pointer to a state.
- The table is at `+0xd0` of the state. It is a `VecDeque` or a `BTreeMap`, told apart by the deque's capacity.
  The deque is searched by `0x4554cb0`; its elements have 0x70 bytes with the value at `+0x18`. The tree is searched
  inline: keys of 0x14 bytes at `+0x3d0` of a node, values of 0x58 bytes at `+8`.
- Keys that are not in the table are skipped. For the others the four bytes at `+0x38` of the value are collected.
- The vector's items have four bytes and alignment 1. The first allocation holds four items.

## What the bytes required

- Items of alignment 1: a `u32` gives another alignment in the growth and error calls. `Ipv4Addr` is such a type.
- The closure captures the whole state, not a reference to its table.

## Inferred, not established

- That the four bytes are an IPv4 address; any four-byte type of alignment 1 gives the same body. All names are stand-ins.
- The other fields of the state and of the value.
- In the harness the iterator is wrapped in a type whose `next` is `inline(never)`, and so is the deque search. In the node
  these calls go to std's own functions. Without this the harness inlines them. The callees are not compared here.
- Sixteen codegen units are used.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.
