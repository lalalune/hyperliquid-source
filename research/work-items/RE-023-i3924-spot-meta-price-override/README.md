# RE-023 i3924: SpotMeta-side token price lookup 0x3c48800 (1 window, 274 B, first-party)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **assets**. Static analysis only; the node binary was never run.

## Result

`crate/` (MIT, rustc 1.95.0, thin LTO, 16 codegen units, `src/node115-base` L1Map) rebuilds `0x3c48800` (274 B): equal to the
node FDE outside its 2 relocation fields (`offline.log`). The ring search call goes to `0x45547e0` (registered
`VecDeque::binary_search_by` for the L1 map). The other field is the GOT slot `0x64e7168`; the node slot holds `0x3c49360`
(`SpotMeta::usdc_wei_per_base_sz`, registered from another packet). The harness callee is a stand-in, so that destination is
recorded as unproven.

## Observations (node bytes)

- Signature `fn(&self, token: u64) -> u64` (token spilled to the stack for `&token`, plain u64 in RAX).
- `self+0x288` holds an `L1Map<u64, u64>`: first word `i64::MIN` selects the tree (root `+0x290`, height `+0x298`, inline
  search over 16-byte rows), any other value the ring (`VecDeque` cap/ptr/head/len at `+0x288..+0x2a0`, out-of-line search).
- On a hit the value is returned. On a miss the same `self` and token go to `SpotMeta::usdc_wei_per_base_sz` through the GOT
  and its u64 is returned.
- Reached only through GOT slot `0x64e6c00` from `0x28cd7a0` and `0x5397b50` (`vote_global.rs` borrow-lend reserve handlers,
  see `src/exchange/src/reserve_vote.rs` `price`). The address sits between `SpotMeta::spot_for_quote` (`0x3c47ae0`) and
  `usdc_wei_per_base_sz` (`0x3c49360`), and the receiver is the same pointer, so it is attributed to assets.

## Inferences and build devices

- The receiver is a `repr(C)` stand-in with the map at the observed offset; the real field name and the struct's other fields
  are unknown. The callee is defined in a second crate (`mt`) so the call goes through the GOT as in the node.
- The function is a trait method reached through a function pointer so that it stays out of line; the first build matched.

Reproduce: `python3 research/work-items/RE-023-i3924-spot-meta-price-override/verify.py --build`.
