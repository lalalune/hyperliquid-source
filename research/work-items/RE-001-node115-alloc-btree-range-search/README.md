RE-001 alloc: BTreeMap range search for the foundation inclusive-prefix range (node #115)
=========================================================================================

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: two FDEs, 0x1d66bc0 and 0x4d39390 (647 B each, 1,294 B), match one rustc 1.95.0 compiled function outside
its 5 relocation fields (raw-equal 627/647 each, 0 differing bytes outside relocations). Both are newly registered here.

What the function is
--------------------
Observed: both FDEs have the same bytes apart from rip-relative displacements. Each has exactly one caller:
0x1d66bc0 is called from 0x2dbda10 (at 0x2dbda4f), the registered foundation L1Map range through an inclusive
20-byte key (packet RE-001-foundation-range-2dbda10); 0x4d39390 is called from 0x4dce210 (at 0x4dce24f), that
window's registered differing-callee copy. The body walks B-tree nodes with keys at +0x270 compared by memcmp(20),
len at +0x34e and edges at +0x350, and dispatches on the bound state through a 4-entry jump table.

Built: probe.rs is RE-001-foundation-range-2dbda10/probe.rs (MIT), copied unchanged. Its prefix root
(L1Map<[u8; 20], [u64; 7]>::range(..=key)) reaches
alloc::collections::btree::navigate::NodeRef::find_leaf_edges_spanning_range for that map and a RangeToInclusive
bound; the compiled instance is 647 B and equals both node FDEs outside relocations.

Inferred, not proved: the key is a 20-byte address type and the value a 56-byte type; [u8; 20] and [u64; 7] are
layout stand-ins and the real names are not recovered here. The code is std alloc code instantiated for foundation,
so the windows carry component foundation with dependency rust-alloc (owners.tsv lists both as lead foundation by
callers-first-party).

Relocations (checked by verify.py for each copy)
------------------------------------------------
- four memcmp GOT calls: each reaches the node GOT slot 0x64dfb50, whose R_X86_64_GLOB_DAT dynamic symbol is memcmp;
- two rip-relative leas of one jump table (0x5cd3a4 for 0x1d66bc0, 0x912ff4 for 0x4d39390): the four entries of each
  node table give the in-function targets 328, 464, 632, 593, the same as the compiled table's relocations.
The fields are masked in the comparison; the compiled object leaves them for the linker. No values decoded from the
target are written into the compiled bytes.

Reproduce
---------
From the repository root (rustc 1.95.0, Python 3 with pyelftools):

    python3 research/work-items/RE-001-node115-alloc-btree-range-search/verify.py           (replay)
    python3 research/work-items/RE-001-node115-alloc-btree-range-search/verify.py --build   (rebuild and compare)
    python3 tools/run_tests.py --only tests/test_alloc_btree_range_search_115.py

offline.log is the raw output of verify.py --write. register.py writes research/byte-windows/dep-rust-alloc-btree-range-search.json
and pins the evidence digests in research/byte-windows.json.

Open
----
The real key and value types; unwind records are left to the bulk unwind run.
