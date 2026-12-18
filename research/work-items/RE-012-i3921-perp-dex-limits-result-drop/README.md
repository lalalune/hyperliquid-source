RE-012 / 3921: perpDexLimits result destructor
==============================================

- Component: info-api. Target: Linux x86-64 node 115,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: the complete FDE 0x29e4f80..0x29e5194 (532 B) matches a rebuilt function outside its
  7 relocation fields (506 raw-equal bytes, 28 relocation bytes, 0 other differences). Newly
  registered. No progress gate is requested.
- The FDEs 0x29e76f0 and 0x29ea8e0 are identical to it after resolving every call, branch and
  rip-relative target (peers.py). They are not claimed here; the copy registration job covers copies.

Observed
--------

- Only caller: the perpDexLimits closure 0x2a44610 (calls at 0x2a44e4b and 0x2a44e66; the peers are
  called at 0x2a44e80 and 0x2a44e33). The closure calls the query 0x297b8c0, which the
  [perp-dex-limits packet](../RE-012-i11361-main-perp-dex-limits/README.md) describes: it writes
  0x8000000000000001 at result +8 for the Main DEX and returns success tag 0x1a2.
- The destructor compares the u16 at +0 with 0x1a2. Any other value tail-jumps to 0x29ec3c0, the
  shared Info error destructor ([RE-012-info-error-cleanup-115](../RE-012-info-error-cleanup-115/README.md)).
- On success the word at +8 selects the payload: i64::MIN + 1 returns; i64::MIN walks a B-tree
  through IntoIter::dying_next (0x2441210) and frees a 24-byte key (String) per entry; any other
  value is the capacity of a ring buffer (cap +8, buffer +0x10, head +0x18, len +0x20) of 32-byte
  elements whose first two words are a String capacity and pointer. Deallocation goes through the
  jemalloc sdallocx slot 0x64df4a0.

Inferred
--------

- The success payload is Option<L1Map<String, u64>> with None for Main. L1Map is the
  ring-or-tree map of src/node115-info-margin-table-view (Ring(VecDeque<(K, V)>) or
  Tree(BTreeMap<K, V>)). A flat three-variant enum gives a different niche test (548 B;
  offline.log). A BTreeSet<String> in place of the tree compiles to the same bytes, so the value
  type of the tree is not determined here beyond having no destructor.
- Key and value types and the exact error type are stand-ins with the observed layout. The error model is the
  repository myinner ActionError (RE-015 batch 11), whose destructor binds to 0x29ec3c0 in this
  comparison. The five result types of
  [RE-012-info-result-unwind-115](../RE-012-info-result-unwind-115/README.md) stay in the harness as
  company: without them the error destructor is inlined (779 B; offline.log).

Unknown
-------

- What the ring buffer rows and the string set hold in the node, and why three monomorphic copies
  exist (likely three codegen units instantiating the same type).

Reproduce
---------

    python3 verify.py --self-test
    python3 verify.py --rebuild --self-test
    python3 peers.py

The first checks the recorded bodies with 8 negative controls, the second rebuilds with
cargo +1.95.0 in an empty directory, the third shows the peer identity. verify.py uses
rebuild_match.py (copied from RE-006-i3921-l4-snapshot-serialize). It reads only object-file
relocations of the rebuilt harness and the node file and binds every relocation to a single node
address, with anchors for the allocator slot, the error destructor and dying_next.
