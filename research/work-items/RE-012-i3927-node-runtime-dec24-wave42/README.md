# RE-012 #3927, dec24 wave 42: adding a client block to the gossip cache (1 FDE, 944 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x5a5d5a0` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party (source location `node/src/gossip_rpc.rs:245`).

[RE-012-node115-client-cache-map](../RE-012-node115-client-cache-map/) matched the three map methods below this function. It left
the function itself open because two address computations came in the other order. This packet closes that.
The behavior was described before in [RE-014-gossip-cache-update-115](../RE-014-gossip-cache-update-115/).

## Observed

The function takes a client block (two `Arc`s) and locks a cache, which is a map from round to client block.

1. It takes the last round in the map, or the start round at +0x38 if the map is empty.
2. If the round of the certificate inside the block differs from it, the map is cleared.
3. The block is stored under its own round plus one (saturating). A replaced block is dropped.
4. While the map has more than 150,000 entries, the first one is removed and dropped.

## What the bytes required

- The two addresses (+0x50 and +0xa0) come from an accessor of the block. It has to stay a function of another crate until the link.
  In the harness an unreachable last match arm does that. If it is inlined earlier, the pair comes out in the other order. The node's own reason is unknown.
- The function shares a codegen unit with both `Arc::drop_slow` bodies, and the map methods are in another one. Otherwise there are
  extra terminate pads, or `clear` is inlined.
- [more.rs](harness/home/src/more.rs) and [maps.rs](harness/home/src/maps.rs) only provide other users of the same code and the unit sizes.
  They claim nothing about the node.

## Inferred, not established

- All names except the source path, and the types of the block's fields.
- The map methods and drop functions that this harness also compiles are not credited here.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands on an FDE
start or in the PLT, that referents and destinations correspond one to one, four known callees and the source location with its path.
`--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires the committed body. `--self-test` rejects one
flipped bit at every byte outside the relocation fields plus six structural corruptions.
