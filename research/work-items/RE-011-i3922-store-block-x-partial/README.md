# RE-011 (issue 3922): node 115 evm_store.rs:322 block poll 0x2a0c920 (PARTIAL)

- Component: evm-rpc (evm_rpc/src/evm_store.rs). Target: node 115 hl-node, SHA-256 a6e2897c...5301.
- FDE 0x2a0c920..0x2a0ced9 (1465 B). Location 0x6445058 (evm_store.rs:322:44, async-fn resume panics).
- Status: PARTIAL. The candidate is 1244 B against 1465 B, so the lengths differ.
  With immediates normalized, 117 instruction lines differ (244 candidate lines vs 295 target lines; see offline.log).
  No byte window is registered and the identity gate is unchanged.
- Toolchain: rustc 1.95.0, release, ThinLTO, codegen-units 16, overflow checks. Captured binaries were not executed.

## Observations (binary)
- State byte at +0x139. The inner get_block_at future (0x2a0bf50, see RE-011-i3922-store-block-at-partial) lives at +0x30 with its state at +0x121.
  The 17 B extra argument is at +0x128..+0x139. The 16 B tag upvar at +0x00 is moved to +0x30. The u64 at +0x10 goes to +0x40 and the u64 at +0x20 to +0x48.
  The u64 at +0x18 is saved to +0x28 and later passed as the third argument of the GOT call 0x64e2250.
- Inner output tags: 4 Pending, 3 Err (StoreErr, 0x60 B), 2 Ok(None), 0 and 1 Ok(Some(block)).
- Err path: StoreErr is passed to the GOT call 0x64e2230. Its result is written at output+0x10, then output {+0: 3, +8: 0}.
- None path: output {+0: 2, +8: 0}. Pending: output {+0: 4, +8: 0} with state 3.
- Some path: the first 0x378 B of the block (a 2-variant header, tag at +0) are copied out. Then these are dropped in place:
  a Vec at +0x378 with 0x28 B elements (per-element drop 0x2310540, the same function as the Vec<0x50 B log> drop),
  a Vec at +0x390 with 0x120 B elements (out-of-line Vec::drop 0x2327e80, inline dealloc), and
  a 0x20 B enum at +0x3a8 (cap niche: BTreeMap {root, height, len} via IntoIter drop 0x24812e0, or VecDeque of 0x38 B elements via 2 x slice drop 0x24af750).
  Then 0x64e2250(out, &header, saved u64) produces the 0x230 B output, which is memcpyed to the return slot.
- 0x2310540 iterates 0x50 B elements: Vec<[u8;32]> at +0 (dealloc len*32) and a bytes::Bytes-style vtable drop at +0x18..+0x38.
- 0x2327e80 iterates 0x120 B elements: drop 0x23097b0 at +0, then Option<Vec<0x50 B>> at +0xe0 (cap niche 1<<63) via 0x2310540.
- 0x24af750 iterates 0x38 B elements with a cap-niche enum at +0x18 (BTreeMap via IntoIter drop 0x2483990, a different instantiation from 0x24812e0).

## Inferences (clean-room harness)
- async fn (store, arg: u64, tag, latest, extra) -> Result<Option<X>, RpcErr>, implemented as
  match get_block_at(..).await { Err(e) => Err(conv_err(e)), Ok(None) => Ok(None), Ok(Some(b)) => conv(b.into_header(), arg) }.
  conv returns the full Result<Option<X>, RpcErr> (the Ok path is a plain 0x230 B memcpy). X starts with a 16 B-aligned niche field (tags 2/3 are written as 16 B).
- Block = {header: 2-variant enum (0x378 B), Vec<{logs: Vec<Log>, ..} (0x28 B)>, Vec<{tx (0xe0 B), Option<Vec<Log>>, ..} (0x120 B)>, enum {Map(BTreeMap), Deque(VecDeque<(String, enum)>)}, 0x18 B Copy}.
  Log is 0x50 B: topics Vec<[u8;32]> plus bytes::Bytes. These shapes are consistent with alloy-style receipts and logs, but the type names are unknown.
- The harness reproduces the future layout, the prologue, the inner-poll call, the Vec<0x28> drop loop and the Vec<0x120> drop sequence (modulo stack offsets).

## Remaining gap (unknown)
- The target inlines the Tail-enum drop (IntoIter construction and the VecDeque as_mut_slices split). The harness calls BTreeMap::drop and VecDeque::drop out of line.
- The target materializes Option<Block> after the Err check, and only then tests None and copies the header. The harness tests None first.
- The target forwards conv_err's result into output+0x10 (call-slot). The harness copies it.
- The variants tried are listed with their results in offline.log.

## Reproduce

    python3 research/work-items/RE-011-i3922-store-block-x-partial/verify.py

Rebuild: cargo +1.95.0 rustc -p mybin --release --bin mybin -- -C save-temps in harness/.
The candidate symbol is mybin::block_x::{{closure}}.
harness/mybin also carries the sibling callers and drop-glue sinks needed to keep the instantiation and inlining shape.
