RE-001-i3925-p01-dedup-iter-drop
================================

Issue #3925, part list vaults-p01. One #115 function, 228 bytes, matches drop glue compiled by rustc 1.95.0 from the
RE-002-node115-alloc-p03-unit-splits probe with one added line, outside its six relocation fields (206 of 228 bytes
raw-equal; every byte outside a relocation field is equal). It is library drop glue (core), not vaults code. It was on
the vaults-p01 list only by address proximity.

Window
------
- 0x34a9290..0x34a9374 (228 B): `core::ptr::drop_in_place::<DedupSortedIter<K, V, vec::IntoIter<(K, V)>>>`.
  Registered as component foundation, dependency rust-core.

Observations (from #115)
------------------------
- Two direct callers, 0x358196c and 0x3581ae2, both inside `BTreeMap::bulk_push` 0x3581510. That window is
  registered by RE-002-node115-alloc-p03-unit-splits for the stand-in row
  `Bytes<20> => Pair<L1Map<Bytes<20>, Pair<Pair<u64, [u64; 3]>, Pair<u64, u32>>>, u64>`.
- The body drops the vec::IntoIter at +0x40 (call 0x3d621f0) and then the peeked row: two `Option` niche values in
  the word at +0x18 skip it. A third niche selects the BTreeMap arm, which drains the tree with
  `btree::map::IntoIter::dying_next` 0x3904b80 and drops no element. Otherwise the arm frees `cap * 48` bytes through
  `_rjem_sdallocx` (GOT 0x635de30). So the value holds an L1Map whose rows are 48 bytes without drop glue. The row
  type of the bulk_push stand-in has 88-byte inner rows, so it does not give this body.
- Relocation verdicts (packet.py, census.json): the cleanup-path drop of the peeked option 0x34a5970 and GOT
  panic_in_cleanup are function equal. _Unwind_Resume goes through the PLT. The IntoIter drop 0x3d621f0 (1014 B here,
  385 B in #115) and dying_next 0x3904b80 (938 B against 938 B, bytes differ) differ and are not claimed.

Method
------
The probe row `Address => Pair<L1Map<Address, [u64; 3]>, u64>` has the same outer layout (24-byte key slot,
40-byte value) and 48-byte Copy inner rows. Built as the probe ships, its DedupSortedIter drop is 128 bytes and
tail-calls the out-of-line `<BTreeMap<Bytes<20>, [u64; 3]> as Drop>::drop` (offline.log, control). rebuild.sh adds one
line to `keep()`: `black_box(call::tree_rows::<Address, [u64; 3]> as *const ())`. That is a second never-inlined
`into_iter().collect()` consumer of that tree, the device in the shared findings. With it, `dying_next` stays out of
line and the drain inlines into the drop, which gives the #115 body. The types are layout stand-ins. The real key and
value types are not identified, and the window label says so. rustc 1.95.0, thin LTO, 16 codegen units,
CARGO_INCREMENTAL=0, v0 symbol mangling as in the probe rebuild. No relocation value is taken from #115 to build the
body.

packet.py is the script of the other p01 packets with one change: it also accepts post-LTO objects whose save-temps
bitcode file has a hashed name prefix (long crate names).

Reproduce
---------
    sh research/work-items/RE-001-i3925-p01-dedup-iter-drop/rebuild.sh $TMPDIR/somewhere   (offline cargo registry, about 1 min)
    python3 -B research/work-items/RE-001-i3925-p01-dedup-iter-drop/packet.py --verify       (saved body against #115)
