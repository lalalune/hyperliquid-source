# RE-009 #3910 / #3927: last step of the bootstrap from gossip (1 FDE, 2,520 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x56467d0` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party (Location `node/src/gossip_config.rs:439:81`).

[RE-012-node115-startup-join-selection-exits](../RE-012-node115-startup-join-selection-exits/) described the exits and arguments of this
function from its instructions. This packet has a source whose compiled form is the same, clean-up paths included.

## Observed

Arguments: a join handle, the expected height, an expected byte, the expected hash (32 bytes), a 0x80-byte message, a 0x30-byte store.

1. The thread is joined. A panic of the thread becomes error 0x42; an error result of the thread is returned unchanged.
2. The state (0x27a8 bytes) must have the expected height at `+0x28`: error 0x3a with the found and the expected height.
3. The store selects the checkpoint of exactly that height (`0x59ffa30`); none is a panic, not an error.
4. The state, a copy of the selected path with its number, and the store by value go to the upgrade (`0x3c13610`), which returns the
   0x42c8-byte state.
5. Its byte `+0xb9a` must equal the expected byte: error 0x43.
6. The state tree is built (`0x4e46090`, second argument 1) and hashed (`0x41c5140`). Another hash than the expected one gives error 0x3c
   with the found and the expected hash.
7. The bytes that came with the state, the message and the height go into one `Arc` (0xb0 bytes). The result is the new state, the
   selected checkpoint and that `Arc`.

## What the bytes required

| Source form | Effect |
| --- | --- |
| `Arc::new` in a `let` of its own before the result | if the allocation fails, the state is dropped before the path. Inside the result expression the order is reversed |
| `JoinInner::join` in the unit of `finish`; the packet's `Arc::drop_slow` in another unit | join is inlined; the handle is first copied to the stack. With both in one unit the copy is gone |
| `std::thread::current()` used in the same unit | the call of the thread handle's `drop_slow` cannot unwind (probably std's own declaration is imported by the link). Without it there is one more landing pad. The two copies of `join` in #115 (`0x15b8810`, `0x5cf7550`) also lack that pad |
| Rows of the state tree, both states, the pair of stores and the store's map have drop code outside, or a second user inside, the unit | those drops stay calls, while the drops of the tree, the store and the message are inlined on the normal path only |
| 9 codegen units for the crate, and `users.rs` | gives the split above |

## Inferred, not established

- All names. The numbers of the error variants are from the tag byte; the other variants are placeholders.
- The unit count is a way to get the split of the code. It says nothing about the node's own setting.
- That the byte at `+0xb9a` is a hardfork number, and that the 0x80-byte value is a message.
- The types have the sizes, offsets and drop shapes that this function shows. The contents of both states are not modelled.
- Callees are stand-ins and not compared here. `verify.py` checks the addresses of known callees, that calls go to function starts, that
  referents and destinations correspond one to one, and the texts and source locations.

## Checks

`offline.log` is the output of `python3 verify.py --rebuild --self-test`: two offline builds, each with an empty `CARGO_HOME`, then the
comparison, then one-bit and structural corruptions, which must all be rejected. The test is
`tests/test_storage_i3910_dec25_bootstrap_finish_115.py`. The source is MIT and independently written.
