# RE-012 #3927, dec24 wave 39: the peer view task of nv_stream.rs (2 FDEs, 1,962 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- Both functions equal compiled Rust outside the relocation fields, over their complete `.eh_frame` FDEs.
  `tools/unwind_compare_115.py` gives `equal` for both.

| Function | Bytes | Tag | What it is |
| --- | ---: | --- | --- |
| `0x5a820d0` | 1,430 | node-runtime | Poll of an async block at `node/src/nv_stream.rs:183` |
| `0x5a3a8d0` | 532 | node-runtime, `vendored-crates` | Drop of its channel receiver; almost all of it is tokio 1.53.1 `Rx::drop` |

## Observed

- The task receives 176-byte messages from an unbounded channel that counts its items, until the channel closes. For each one it locks
  a shared state, passes the first vector (32-byte rows) to the map at +0x28 and the second (64-byte rows) to the map at +0,
  and raises the height at +0x60 to that of the message if that is not lower. The lock is released before the message is dropped.
- After the last message it drops the receiver, then the shared state.
- The message's drop code is `0x5a52040`, registered as the drop of the consensus `PeerView`.
- The enum at +0x30 of the message has three variants: a B-tree map, nothing, and a vector of 32-byte items with one more word.

## What the bytes required

- The three updates are one method of the state. Written directly in the loop, one argument is set up in a different order.
- `channel` creates its counter before the tokio channel. In the other order, a failed allocation drops the bare tokio
  receiver, that drop code has two users, and it stays out of `0x5a3a8d0`. This differs from the order in
  [channel-forwarder-inlined](../RE-012-node115-channel-forwarder-inlined/), whose matched functions do not contain `channel`.
- The task and tokio's channel code share a codegen unit and tokio's block list is in another one. A
  [library crate](harness/home/src/lib.rs) with 2 units and two small functions (`open`, `state`) gives that.

## Inferred, not established

- All names except `PeerView` and the source paths. The two small functions have no known counterpart in the node.
- The value types of the maps. The map helpers `0x5acfd40` and `0x5ad0110` are stand-ins and stay open.
- The order inside `channel` is one cause that gives the bytes, not the only possible one.

## Checks

`verify.py` checks the target digest, the complete FDEs, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, the 12 jump table entries, and
three panic locations with their source paths. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires the
committed bodies. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus twelve structural corruptions.
