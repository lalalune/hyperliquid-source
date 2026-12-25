# RE-012 #3927, dec24 wave 33: drop code of a struct with caches, tables and a view (1 FDE, 1,320 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x2c84ed0` (node-runtime, 1,320 bytes) equals one compiled `drop_in_place` outside the relocation fields, over
  its complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.

## Observed

The function drops these parts in this order. The order is the declaration order of the fields.

| Offset | Part | Drop code |
| --- | --- | --- |
| `+0x0` | deque of 32-byte items; small table of 32-byte entries at `+0x20` | inline |
| `+0x50` | the same with 64-byte entries | `0x2c8f970` |
| `+0x1c8` | small table, 0x78-byte entries | `0x24fb270` or `0x247d530` |
| `+0x1e8` | small table, 0x68-byte entries | `0x24fb630` or `0x246df60` |
| `+0x208` | small table, 0x198-byte entries | `0x2500990` or `0x2480c00` |
| `+0xa0` | deque of 8-byte items and a table of 40-byte entries | `0x2c87760` |
| `+0xf0` | string | inline |
| `+0x288` | counted channel sender | `0x2ca6ba0` |
| `+0x228` | small table, 0x60-byte entries | `0x24f9930` or `0x247dcd0` |
| `+0x248` | view: a tree, and a second tree at `+0x260` | `0x24726c0`, then inline |
| `+0x2b0`, `+0x2b8`, `+0x2c0` | three `Arc`s | `0x5a8c110`, `0x5a8e090`, `0x5a8eb50` |
| `+0x118` | larger part | `0x2c9a120`, as a tail call |

A small table is a deque or a tree, told apart by the deque's capacity. The size of the whole struct is not seen here.

## What the bytes required

- With the fields declared in drop order, rustc itself puts them at the node's offsets; the harness asserts them. That needs
  a value with many unused bit patterns (a flag here) in the last 16 bytes of the view, or it is placed after the sender.
- The first tree of the view has a type that nothing else in the harness walks, the other trees have other users.
- The drop code of the three `Arc`s and of the lock name is made in another crate, that of the sender in the same one.

## Inferred, not established

- All names, the key and item types, and the contents of the rows, the sender and the larger part. The rows only own enough
  for their drop code to stay a call. The bodies of the callees are not compared.
- The unused parts of the struct, and its size of 0x2c8 bytes.
- The functions in `users.rs` and `whole.rs` only stand in for other users of the types. Sixteen codegen units are used.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.
