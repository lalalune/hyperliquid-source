# RE-011 (issue 3922): node 115 evm_store.rs:322 block poll 0x2a0c920 (PARTIAL)

- Component: evm-rpc (evm_rpc/src/evm_store.rs). Target: node 115 hl-node, SHA-256 a6e2897c...5301.
- FDE 0x2a0c920..0x2a0ced9 (1465 B). Location 0x6445058 (evm_store.rs:322:44, async-fn resume panics).
- Status: PARTIAL (narrowed 2026-12-17). The candidate is 1481 B against 1465 B, so the lengths differ.
  With immediates normalized, 11 instruction lines differ (302 candidate lines vs 295 target lines). Earlier: 1244 B, 117 lines.
  No byte window is registered and the identity gate is unchanged.
- What closed most of the gap. These facts came from RE-011-i3922-store-block-tx-count, which matches the sibling 0x2a0c2d0:
  - the tail type tree;
  - the 0x378 B block as a struct with a Bytes at +0x40 and a body at +0x330;
  - bytes 1.11.1;
  - the source form let Some(Block { header, .. }) = get_block_at(..).await? else { return Ok(None) }; conv(header, arg).
  The ? uses a cross-crate From<StoreErr> for RpcErr that calls the GOT converter (0x64e2230 = 0x1705060).
- Remaining gap: the candidate makes one extra 0x378 B copy of the header before the GOT call 0x64e2250.
  That temporary enlarges the frame past 4 KiB (stack probe), and the loop alignment nop differs.
  The candidate MIR has _22 = move _8; conv(move _22, ..), and the header local carries a drop flag.
  The target passes the binding slot directly. The source form that avoids the temporary is unknown.
  The sibling 0x2a0b970 does keep such a copy before its call to 0x232dff0.
- Toolchain: rustc 1.95.0, release, ThinLTO, codegen-units 16, overflow checks. Captured binaries were not executed.

## Observations (binary)
- State byte at +0x139. The inner get_block_at future (0x2a0bf50, see RE-011-i3922-store-block-at-partial) lives at +0x30 with its state at +0x121.
  The 17 B extra argument is at +0x128..+0x139. The 16 B tag upvar at +0x00 is moved to +0x30. The u64 at +0x10 goes to +0x40 and the u64 at +0x20 to +0x48.
  The u64 at +0x18 is saved to +0x28 and later passed as the third argument of the GOT call 0x64e2250.
- Inner output tags: 4 Pending, 3 Err (StoreErr, 0x60 B), 2 Ok(None), 0 and 1 Ok(Some(block)).
- Err path: StoreErr is passed to the GOT call 0x64e2230. Its result is written at output+0x10, then output {+0: 3, +8: 0}.
- None path: output {+0: 2, +8: 0}. Pending: output {+0: 4, +8: 0} with state 3.
- Some path: the first 0x378 B of the block (its first word is a 2-state niche, values 0/1) are copied out. Then these are dropped in place:
  a Vec at +0x378 with 0x28 B elements (per-element drop 0x2310540, the same function as the Vec<0x50 B log> drop),
  a Vec at +0x390 with 0x120 B elements (out-of-line Vec::drop 0x2327e80, inline dealloc), and
  a 0x20 B enum at +0x3a8 (cap niche: BTreeMap {root, height, len} via IntoIter drop 0x24812e0, or VecDeque of 0x38 B elements via 2 x slice drop 0x24af750).
  Then 0x64e2250(out, &header, saved u64) produces the 0x230 B output, which is memcpyed to the return slot.
- 0x2310540 iterates 0x50 B elements: Vec<[u8;32]> at +0 (dealloc len*32) and a bytes::Bytes-style vtable drop at +0x18..+0x38.
- 0x2327e80 iterates 0x120 B elements: drop 0x23097b0 at +0, then Option<Vec<0x50 B>> at +0xe0 (cap niche 1<<63) via 0x2310540.
- 0x24af750 iterates 0x38 B elements with a cap-niche enum at +0x18 (BTreeMap via IntoIter drop 0x2483990, a different instantiation from 0x24812e0).

## Inferences (clean-room harness)
- async fn (store, arg: u64, tag, latest, extra) -> Result<Option<X>, RpcErr>. Current best form:
  let Some(Block { header, .. }) = get_block_at(..).await? else { return Ok(None) }; conv(header, arg)
  (? through a cross-crate From<StoreErr> for RpcErr calling conv_err).
  conv returns the full Result<Option<X>, RpcErr> (the Ok path is a plain 0x230 B memcpy).
  X starts with a 16 B-aligned niche field (tags 2/3 are written as 16 B).
- Block = {block (0x378 B: header 0x300 with Bytes at +0x40, 0x30 B, body at +0x330), Vec<0x28 B>, Vec<0x120 B>, tail enum, 0x18 B Copy}.
  This is the layout that RE-011-i3922-store-block-tx-count matches for the sibling 0x2a0c2d0. Type names are unknown.

## Remaining gap (unknown)
- Resolved in this revision:
  - the inlined Tail-enum drop (tail type tree);
  - the Option<Block> materialization order before the None test (the struct pattern on the awaited temporary);
  - the conv_err call-slot forwarding (a From impl in mylib).
- Open: the extra 0x378 B header copy before the conv call, with the larger frame and stack probe it causes, and one loop-alignment nop.
  See the status above and offline.log, which lists the variants tried and their results.

## Reproduce

    python3 research/work-items/RE-011-i3922-store-block-x-partial/verify.py

Rebuild check: python3 research/work-items/RE-011-i3922-store-block-x-partial/verify.py --rebuild (cargo +1.95.0, offline crate cache).
The candidate symbol is mybin::block_x::{{closure}}.
harness/mybin also carries the sibling callers and drop-glue sinks needed to keep the instantiation and inlining shape.

## Source-form variants (negative results)

`python3 variants.py` rebuilds nine forms of the `block_x` body and records each body length and
normalized diff against the #115 body (raw output in `offline.log`). The extra 0x378-byte header
argument copy is still there in every variant. The best result stays at 11 lines (1481 vs 1465 B), from
the committed `let Some(Block { header, .. }) = ... else` form and from the equivalent
`let header = match .. { Some(Block { header, .. }) => header, .. }` form. Match arms, if-let,
whole-block bindings, `map_or` and `map(|b| b.header)` are all worse (117 to 229 lines). Status stays PARTIAL.
