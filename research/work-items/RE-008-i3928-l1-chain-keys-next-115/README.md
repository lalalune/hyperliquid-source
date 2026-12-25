# L1Map key chain iterator next (0x3d3af50) and size_hint (0x3d3b230), node 115

Status: two complete functions match. next (206 B) matches outside
relocations: 198 of 198 non-relocation bytes equal, 2 call fields bound to the
same callee. size_hint (331 B, added 2026-12-22) has no relocations and all
331 bytes are raw-equal. Partial for the risk component; it closes these two
windows only.

## Observation (binary)
- 0x3d3af50..0x3d3b01e is one .eh_frame FDE. It calls 0x37c5ba0 twice
  (alloc btree_map::Iter::next in the rebuild).
- Direct callers (callers.py): 0x3dc77da and 0x3dc78c0 inside 0x3dc77c0
  (Vec::from_iter), called only from 0x451e5ba inside 0x451e590
  (BTreeSet::from_iter), called only from 0x44760d4 inside 0x4473d10.
- RE-001 owners.tsv lists 0x4473d10 as proved `component:risk` by its own panic
  location l1/src/clearinghouse/clearinghouse.rs:214, so the window is
  registered under risk. Earlier notes guessed assets from the address
  neighbourhood; the owner table overrides that.

- 0x3d3b230..0x3d3b37b is one .eh_frame FDE with no calls. It reads the chain
  halves' tags (3 = half exhausted, 2 = Small), divides VecDeque slice spans
  by 72 (multiply by 0x8e38e38e38e38e39) and reads the btree length at +0x40.
  Its only direct caller is 0x3dc77f0, inside the same Vec::from_iter
  0x3dc77c0, so it has the same owner (risk; owners.tsv also lists it as
  risk lead by callers).

## Reconstruction (probe.rs)
`a.iter().map(|(k, _)| k).chain(b.iter().map(|(k, _)| k)).copied()` over two
`L1Map<u64, Row>` with `Row = [u64; 8]`. The L1Map iterator enum must list
`Small(vec_deque::Iter)` before `Large(btree_map::Iter)`; swapping them is one
of the rejected source controls. The L1Map iterator forwards `size_hint` to the
VecDeque or btree iterator. `keep` takes the addresses of `next` and
`size_hint` so they are emitted out of line, as a build device; that is not a claim about the node.

Build: rustc 1.95.0, edition 2024, rlib, opt-level 3, overflow checks,
codegen-units 16, PIC (see verify.py FLAGS).

## Inference / unknowns
- The real key and value types are inferred from layout only (8-byte copied
  key, 72-byte (K, V) rows). Which clearinghouse maps are chained is unknown.

## Reproduce
    python3 research/work-items/RE-008-i3928-l1-chain-keys-next-115/verify.py
    python3 research/work-items/RE-008-i3928-l1-chain-keys-next-115/verify.py --static
    python3 research/work-items/RE-008-i3928-l1-chain-keys-next-115/callers.py

offline.log has the outputs; negative controls: 529 byte changes, 2 call
destinations and 6 source edits are all rejected. Swapping the enum order
changes next but not size_hint, so that edit is a control for next only
(the failed size_hint attempt is in offline.log).
