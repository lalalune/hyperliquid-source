# 0x2cfa3f0: L1Map collect from a mapped L1Map iterator (partial)

- Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Allocated to dex-registry (issue 3920) by address. The owner is not established: the only callers
  are two sites in 0x2a5b250 (0x2a5b352, 0x2a5b470, argument `rsi = [r14+0xb00]`), and 0x2a5b250 has
  no comparison window.
- No window is registered. The rebuild is 4 bytes short of the node body, so it is not a match.

## Observed in node 115

- The function takes an output pointer and one state pointer. It builds a 10-word iterator on the
  stack: the iterator of the L1Map at state+0x2f8 (ring of 24-byte pairs, or a BTreeMap; ring tag 2)
  and the address state+0x90 as the only closure capture, and passes it to the out-of-line
  Vec::from_iter 0x2381930. The pairs it collects are 80 bytes: a u64 key at offset 0 (compared by
  the dedup callee 0x231a970) and a 72-byte value whose drop (0x2311360) frees a String, a Vec of
  Strings and an Option of String.
- The rest is the base L1Map::from_iter body of RE-001-node115-base-l1map-from-iter inlined: stable
  sort (insertion sort 0x26c82b0 below 21 rows, driftsort through the GOT otherwise), dedup keeping the
  last pair, then a BTreeMap (0x23b1980) above 64 rows or a shrunk VecDeque (0x24d64b0).
- The map is built in a 32-byte stack temporary and then copied to the output, and the frame is 0x98.
- Unwind: the Vec cleanup drop (0x2ddd210) has no landing pad; the VecDeque cleanup drop (0x2de1af0)
  unwinds to one terminate pad at the end.

## Source and result

`scan.rs` is the rebuild (layout stand-ins; the names are ours). `compare.py` compiles it with
rustc 1.95.0 as an rlib (opt-level 3, overflow checks, 6 codegen units) linked into an executable with
thin LTO, and writes `offline.log`:

- 560 B against 564 B, 129 against 130 instructions, 3 differing normalized lines: the node computes
  the BTreeMap front-handle tag with `setne r8b` and later `mov dl,r8b`; the rebuild uses `setne dl`.
- The unwind record has the same CIE, personality and LSDA structure (6 call sites, one terminate
  action); the LSDA offsets after the differing instruction are 4 bytes lower.
- Variant built by the same script: `inline` on `L1Map::iter` and no attribute on `Iter::size_hint`.
  It is 564 B, 130 instructions, and its LSDA is equal to the node's (CFA program differs only in
  padding), but 72 normalized lines differ: it reproduces `setne r8b` / `mov cl,r8b`, computes the
  closure capture as `add rsi,0x90` at the join instead of `lea rax,[rsi+0x90]` at entry, and so
  allocates the first 60 instructions to other registers. From instruction 60 on it equals the node.
  Neither build is registered.

What gave the node shape, and what did not (trials in the lab, not logged here):

- A wrapper return type (Option, Result with unit error, or a newtype; all build the same) gives the
  stack temporary. A plain L1Map return writes the map in place (about 80 normalized lines differ).
- `from_iter` must inline (no `inline(never)`); with it the body is 233 B.
- The closure must capture `&state.ctx`, not the state (`let ctx = &r.ctx` first).
- The terminate pad needs the VecDeque drop outside the function's codegen unit. `comp::dq` (extra
  VecDeque users) does that at 6 units; without it 4 units gives no terminate pad and 16 units two pads.
- Tried without effect on the `setne` register: edition 2021, a cargo workspace with tikv-jemallocator,
  variant order of L1Map and of its iterator, inline attributes on `iter`, `next` and `size_hint`,
  `range(..)` for the tree iterator, five closure and binding forms, other value types, and L1Map in a
  separate crate (then `from_iter` is not inlined). The node set_pair 0x2bf2a60 shows the same
  `setne r8b` / `mov dl,r8b` pair.

## Not established

- The owner, the value and key types, and the source form that gives both the node register choice and
  the capture address at entry.
