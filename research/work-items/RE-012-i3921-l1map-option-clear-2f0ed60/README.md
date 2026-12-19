RE-012 / 3921: L1Map Option-clearing pass 0x2f0ed60
====================================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: the complete FDE 0x2f0ed60..0x2f0eea2 (322 B) matches a rebuilt function outside its 2
  relocation fields: 314 raw-equal bytes, 8 relocation bytes, 0 other differences (offline.log).
  Newly registered (component assets, see Owner). No progress gate is requested.

Observed
--------

- The function takes one pointer and reads an L1Map at +0x10: the word at +0x10 equal to i64::MIN
  selects the B-tree (root +0x18, height +0x20, length +0x28); otherwise it is a VecDeque of 0x88-byte
  pairs (cap +0x10, buffer +0x18, head +0x20, length +0x28).
- It builds a 9-word iterator in one shared store block and calls 0x2ecf770 directly in a loop.
  0x2ecf770 is registered on main as L1Map::IterMut::next (K = 8 B, V = 128 B), window
  node115-fp-foundation-l1map-iter-2ecf770.
- For each value: if the byte at +0x10 is nonzero, it maps the words at +0x18 and +0x70 to their
  sortable keys (x >= 0: x | i64::MIN, else !x) and, when they are equal, stores the quadword 0 at +0x10.
- No direct caller. The only reference is GOT slot 0x64e6d38, used by the indirect call at 0x296c84f
  in 0x296a390.

Inferred
--------

- The value holds an Option<f64> at +0x10 (tag widened to 8 bytes, payload at +0x18) and an f64 at
  +0x70: setting it to None explains the quadword store, and a bool flag variant differs only there
  (0.990, variants/bool-flag.rs). The meaning of the two fields is not determined.
- The node builds the L1Map iterator as a value that is moved once (here: a struct wrapping the
  Small/Large enum). Building the enum directly in the iterator slot stores per match arm and gives
  a different body (0.425, variants/per-arm-stores.rs). This is a source shape that reproduces the
  bytes, not proof of the node's type names.
- Owner: owners.tsv gives 0x2f0ed60 no owner (unknown); its only referencing function 0x296a390 is
  lead component:assets (inlined Locations). The window is attributed to assets on that basis.
- The executable link (rlib, then bin with -C lto=thin) is needed: in a staticlib the generic
  IterMut::next instance keeps default visibility and is called through the GOT.

Unknown
-------

- The concrete key/value types, what the cleared Option means, and the caller's purpose.
- The scratch variant scores in offline.log are instruction-text similarity ratios from a scratch
  comparison script, not byte comparisons.

Reproduce
---------

    python3 verify.py --self-test
    python3 verify.py --rebuild --self-test

The first checks the recorded body with 8 negative controls; the second rebuilds with
cargo/rustc +1.95.0 in an empty directory and compares. rebuild_match.py is copied from
RE-012-i3921-clearinghouse-state-by-dex; the only change is the callee-renamed control, which points
the single callee relocation at the compared function when there is no second callee.
