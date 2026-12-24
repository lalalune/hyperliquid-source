RE-002 node 115: rust-core owner corrections 9 (drop glue of alloc types in fees and abci packets)

Lead review for issue 11390, follow-up to corrections 6 to 8. Four registered windows (1,204 bytes) carried
`dependency: rust-alloc` although the compiled symbol their packet records is `core::ptr::drop_in_place` glue:

| Window | Bytes | Glue of |
| --- | ---: | --- |
| node115-fees-referrer-bulk-34a7a00 | 256 | `DedupSortedIter<..>` (FeeTracker referrer rows) |
| node115-fees-referrer-bulk-3d82030 | 433 | `Vec<([u8; 20], Referrer)>` |
| node115-fees-schedule-drop-45300f0 | 340 | `<VecDeque as Drop>::drop::Dropper` |
| node115-abci-filtered-storage-4c2f3f0 | 175 | `DedupSortedIter<[u8; 20], ..>` |

By the registry rule (drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4) they are now tagged rust-core.
No extent, body, relocation, label, component or credit count changes.

The writers (census.py build_delta of RE-004-fees-referrer-bulk, RE-004-fees-schedule-drop, RE-009-abci-filtered-storage)
now derive the tag from each record's symbol instead of a constant. Their main() needs the target builds and was not
rerun; census.json and bodies.bin are unchanged.

Observed, from check.py; raw output in offline.log
- Each window is registered once, in the shard named in owners.json, tagged rust-core, and its packet's census.json
  records a drop_in_place symbol at the same start.
- check.py imports each census.py, runs build_delta on the committed census.json and compares the tag of every window
  it produces (14 windows in all, including the ones that keep rust-alloc) with the registry: all agree.

Still open (own writers, not changed here): 0x3d54b40, 0x247a840, 0x282b1d0, 0x1c5cfb0, 0x48587f0, 0x1768aa0, 0x475cb90.

Commands: python3 -B check.py (read-only). Raw output in offline.log. MIT.
