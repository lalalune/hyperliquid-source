RE-002 / issue 3929 · node 115 · compiler drop glue matched with layout-equivalent stand-in types (rust-core, rust-alloc)
=====================================================================================================================

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only: the captured binary is read and never executed. offline.log holds the raw commands and outputs.
Worker: rust-core-p03 (part list rust-core-p03).

Result
------

45 complete .text FDEs (16,442 B, 15,268 raw-equal) compare relocation-qualified with bodies compiled by rustc 1.95.0.
Each one is equal to a compiled body outside its 4-byte relocation fields. They are 15 distinct bodies:

- 3 x 1472 B: an out-of-line drop_in_place body for an unidentified type T. It is compiled as Call::drop, an
  inline(never) wrapper over drop_in_place of T.
- 9 x 488 B: drop_in_place of a struct that drops two small-or-tree maps and then a BTreeMap.
- 2 x 504, 4 x 362, 5 x 215 and 1 x 157 B: drop_in_place of further stand-in structs.
- 6 x 276, 2 x 140, 2 x 125 and 5 x 95 B: drop_in_place of the BTreeMap IntoIter DropGuard.
- 3 x 252 B: the BTreeMap Drop impl (rust-alloc).
- 1 x 259 B: the btree_map::IntoIter Drop impl (rust-alloc).
- 2 x 135 B: drop of a slice of stand-in structs.

Of the 327 relocation fields, 189 resolve equal: mostly _rjem_sdallocx through the GOT, _Unwind_Resume and
panic_in_cleanup. 114 differ: they are callees whose compiled body is a stand-in, such as dying_next for a stand-in
key/value pair, a nested drop, or a Stub for an unidentified callee. 24 are unverified. The test checks that every
PLT32 callee field lands on the start of a complete FDE, or on the _Unwind_Resume stub at 0x63f0a50.

Not registered, but listed in windows.json under rejected:
- 14 windows that also match are already registered by other packets: rust-core-p02-state-drops and
  foundation-tagged-buffers. They add no credit here.
- 3 windows of 1458 B (0x230b5f0, 0x51c32d0, 0x5b1eb10) fail the one-destination-per-callee rule (see Method, step 4).

Method
------

1. generator/ (written for this packet) symbolically executes each target drop function on my part list.
   - It folds the result into a drop sequence; generator/fold.txt holds the folds. The notation is:
     Vec(@+off)*elem frees cap*elem at that offset; Tree(@+off)[leaf] is a BTreeMap IntoIter loop over a
     dying_next callee with that leaf node size; switch is an enum or niche tag; call addr[size] is an
     out-of-line nested drop. (fold.txt writes the leaf size in angle brackets.)
   - It then writes Rust stand-in types whose drop glue has that sequence.
   - drops.rs is the generated source: stand-in structs/enums over Vec, VecDeque, BTreeMap, Option, and a
     tikv-jemallocator-style global allocator that calls _rjem_sdallocx.
2. build.sh compiles drops.rs with rustc 1.95.0, edition 2021, opt-level 3, overflow checks, ThinLTO and
   codegen-units 16, and keeps the 16 codegen-unit objects. The build is deterministic: the object hashes in
   offline.log reproduce.
3. pack.py runs tools/relmatch.py over the objects and keeps the windows listed in select.json: hits of 16 B or
   more on my list. It records bodies.bin, bodies.json and windows.json, and writes the shard
   research/byte-windows/dep-rust-core-p03-drops.json and the evidence pins.
4. It rejects any window in which one compiled callee symbol resolves to two different target addresses. That
   rule drops 3 windows: 0x230b5f0, 0x51c32d0 and 0x5b1eb10, 1458 B each.

Limits: read before reusing
---------------------------

- Credit is layout-equivalent only. Field offsets, element sizes, BTree leaf sizes, enum and niche tags and the
  drop order are pinned. The real owner types, field names and key/value types are not identified.
- Callee bodies, such as dying_next and nested drops, are checked only to start complete FDEs. Most target
  dying_next bodies are already registered by other packets, as 938-byte windows of
  RE-002-node115-location-order-link and others.
- Windows are component foundation, since the owner is not identified. The dependency is rust-core for core::ptr
  drop glue and rust-alloc for the BTreeMap and IntoIter Drop impls.
- Smaller hits of 15 bytes or less are left unregistered: ret, jmp and __rust_alloc bodies. So are hits outside my
  part list.

Files
-----

This directory holds drops.rs, build.sh, pack.py, select.json, bodies.bin, bodies.json, windows.json, offline.log
and MANIFEST.sha256.

- tools/ holds relmatch.py, relobj.py and relnode.py: copies of the shared matcher of the rust-core lane, credited
  to the rust-core lead.
- generator/ holds the drop folder and type generator. It needs the node115.sqlite index of the lane, which is not
  committed, and is not part of the check.
- The test is tests/test_rust_core_p03_drop_layouts_115.py.
- To rerun the generator, set RUST_CORE_TOOLS to the directory that holds node115.sqlite and the lane tools, and TMPDIR to a scratch directory.
