RE-002 node 115: rust-core owner corrections 8 (probe drop glue in upper-l1map tail bindings)

Lead review for issue 11390, follow-up to RE-002-node115-core-owner-corrections-6 and -7. Four tail-binding packets
under RE-001-node115-upper-l1map-drop-variants/tail-bindings (optional-capacity, owned-storage, stride-scheduling,
tagged-order) registered `core::ptr::drop_in_place` glue of probe stand-in types (`drop_in_place<probe::Mixed>`,
`<probe::Late<6>>`, ...) as rust-alloc. Their verify.py now picks the tag from the compiled symbol: drop glue gets
rust-core, anything else keeps rust-alloc. 22 windows (1,552 bytes) change tag; every window of the four shards was
glue. No extent, body, relocation, label, component or credit count changes.

Observed: check.py (the corrections 6 checker) finds each window once, in its shard, tagged rust-core, with a
drop_in_place symbol in its packet's records.json. Each verify.py --emit run printed output byte-identical to the
sub-packet's offline.log and changed only its shard (apply.log). The tests naming the packet were rerun (tests.log).

Not changed: bounded-collect and boxed-unwind also write rust-alloc, but none of their windows is drop glue; weak-values
writes no symbol per window and was not examined. Other drop glue still tagged rust-alloc, in packets with their own
writers: 0x3d54b40, 0x247a840, 0x282b1d0, 0x1c5cfb0, 0x48587f0, 0x4c2f3f0, 0x1768aa0, 0x45300f0, 0x34a7a00, 0x3d82030,
0x475cb90 (glue of alloc types such as BTreeMap, Vec, DedupSortedIter); 0x282abb0 (RE-007-node115-container-drops
records the instance as vec::IntoIter::drop, so it stays rust-alloc); 0x29e7670, 0x29e8ff0 (core-drop-partials).

Commands: python3 -B check.py (read-only). Raw output in offline.log, apply.log and tests.log. MIT.
