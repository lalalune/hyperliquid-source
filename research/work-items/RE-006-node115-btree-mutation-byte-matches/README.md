# RE-006 node #115: BTreeMap mutation helper byte matches

Status: partial evidence packet for the orderbook (RE-006) identity gate. No gate change.

## Observations

- main.rs is an independent MIT probe: for each of 14 key/value layouts observed in node #115 it
  defines never-inlined wrappers around BTreeMap insert, pop_first, pop_last, split_off, append,
  clear, retain, range, iter, into_iter, entry and drop.
- verify.py compiles it with rustc 1.95.0 ThinLTO (the flags of the sibling search packet), keeps
  every outlined alloc::collections::btree body of at least 64 bytes except search_tree, drops
  byte-identical duplicates, and scans every node #115 .eh_frame_hdr FDE window of the same length.
- Windows already claimed by RE-006-node115-btree-search-byte-matches or
  RE-006-node115-btree-helper-byte-matches are excluded, so no byte is counted twice.
- Result (records.json): 186 windows, 27984 B. 8 windows are raw-equal (split_off split bodies of
  293/313 B and a 202 B navigate leaf-edge walk), 178 windows are equal outside 748 relocation bytes.
- 175 of the windows are the 139 B BTreeMap Drop::drop body. Each has a single rel32 call, resolving
  to 93 distinct callees (the per-layout IntoIter drop) across the 175 windows.
- 3 windows are BTreeMap Iter::next bodies (496/516 B, 4 relocations each).

## Acceptance rule

A masked window is accepted only when it is relocation-consistent: every use of one compiled
symbol inside the window must recover the same absolute target from the node #115 bytes.
verify.py --self-test flips one byte of the first window and requires that window to drop out.

## Inferences

- The Drop windows are monomorphisations of the same generic body; only the callee differs. They
  close bytes, not the identity of the value type, which this packet does not establish.
- split and navigate bodies are layout-dependent, so a raw-equal match also pins the node layout
  (key size, value size, CAPACITY 11) for those windows.

## Unknowns

- insert_recursing is not emitted as a standalone body by this probe (inlined into the insert
  wrapper). do_merge and fix_node_and_affected_ancestors are emitted (28 bodies) but match no FDE
  window of node #115: they are probably inlined into callers there, or need other layouts.
- Callee identity for the 93 Drop targets is not mapped to source types here.

## Reproduce

    python3 research/work-items/RE-006-node115-btree-mutation-byte-matches/verify.py --self-test
    python3 -m unittest tests/test_btree_mutation_byte_matches_115.py

## Registry overlap (correction, 2026-12-17)

An independent audit found that this packet reads as new coverage but adds none. Checked by
`research/work-items/RE-006-node115-btree-registry-overlap/overlap.py` (output in that packet
`overlap.json` and `offline.log`): **all 186 windows (27,984 B) were already registered** in
`research/byte-windows.json` with the same extents, and every one of those registry entries has a
source body hash equal to the target body hash (raw-equal), from the RE-002 link packets
(`RE-002-node115-hashbrown-collections-drop-link`, `RE-002-node115-collections-peer-relocations`,
`RE-002-node115-location-order-link`) and the thinlto wave censuses. This packet is independent
corroboration with **0 new bytes**, and its 178 masked windows are a weaker state than the registry
already holds. For the 175 one-relocation Drop windows the relocation-consistency rule is vacuous
(a single rel32 always agrees with itself). These are foundation-owned std monomorphizations, not
first-party orderbook bytes.
