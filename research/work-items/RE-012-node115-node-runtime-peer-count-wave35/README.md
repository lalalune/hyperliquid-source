RE-012 node #115: unknown-peer count under a parking_lot read lock, 0x4fabf60 (partial: unmatched same-extent candidate)
=====================================================================================================================

| Window | Bytes | Instructions aligned equal | Outside relocation fields | CFI | LSDA | Result |
| --- | ---: | ---: | --- | --- | --- | --- |
| 0x4fabf60..0x4fac30f | 943 = 943 | 237 (model 249, node 252) | 322 bytes differ | equal | 2 bytes differ | unmatched same-extent candidate |

All numbers come from result.json, written and replayed by compare.py (offline.log).

Observed in #115 (static disassembly, callers.py)
- Only caller: 0x5a628d0 (call at 0x5a62cd8, child peers status log task in node gossip code), which passes rdi = a
  pointer to an Arc (parking_lot RwLock state at ArcInner+0x10, data at +0x18) and rsi = its own field +0x28.
- The callee read-locks (parking_lot 0.12.3 fast path inlined, slow paths 0x5bb1a60 / 0x5bb2110), iterates an L1Map
  (VecDeque of 24-byte rows with a 4-byte key at +0, or a BTreeMap whose Iter::next is the out-of-line instance
  0x5135900), copies each key to the stack, searches a BTreeSet keyed by the same 4-byte type (keys compared after
  bswap, as Ipv4Addr is ordered; leaf keys at +8, len u16 at +0x36, edges at +0x38) and counts the keys that are
  absent with a saturating increment (inc; cmove -1), then read-unlocks and returns the count. An empty set gives two
  separate counting loops (LLVM unswitching).

Model (harness/, cargo +1.95.0, jemalloc, thin LTO, cg16, vendored parking_lot 0.12.3)
- harness/sampler/src/l1map.rs: L1Map in a separate library crate (Small(VecDeque) first, as in
  src/node115-base/src/l1_map.rs). iter() without an inline attribute is required: with #[inline] the BTreeMap
  iterator construction becomes branchy. The
  BTreeMap arm calls large_next, an inline(never) stand-in for 0x5135900. Copying the base crate Iter verbatim
  (plain enum, rows.next()) lets LLVM inline the btree next, unlike #115.
- harness/src/peers.rs: unknown_peers(&Arc<RwLock<L1Map<Ipv4Addr, [u8; 20]>>>, &BTreeSet<Ipv4Addr>) -> usize with
  a for loop over iter().map(|(ip, _)| *ip), continue when known.contains(&ip), n = n.saturating_add(1). The value
  type [u8; 20] is a layout stand-in (any 20-byte, alignment-one value keeps the key at row offset 0); the real
  value type is not established. Iterator::count() is ruled out: under overflow-checks it adds an overflow panic
  that #115 does not have.

Result: same length and frame, CFI equal, all 7 relocation fields resolve to the bound #115 targets. Difference:
loop block layout. #115 re-dispatches on the iterator tag in both loop latches (found and counted) and keeps a
null-pointer test after the exhausted VecDeque arm; the model threads that test and merges the latch into one loop
header (the model has 3 fewer instructions; the byte length is equal by coincidence of padding and encodings).
Variant runs (fold/filter spellings, Large-first iterator enum, codegen units 1/4/8, an opaque btree next) are not
committed and gave the same or larger differences; only the committed model is evidence.

Owner: node-runtime (only caller in node gossip code). It was registered as an unmatched same-extent candidate. That
window is withdrawn: RE-012-i3927-node-runtime-dec24-wave27 matches the function outside its relocation fields and holds
the window. The model and its differences stay here as a negative result.

Reproduce: python3 compare.py (replay against artifacts/node/115/hl-node), PROFILED_TARGET=<dir> python3 compare.py
--rebuild (needs rustc 1.95.0 and the vendored crates). No captured code runs.
