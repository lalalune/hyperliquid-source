RE-002 node 115: rust-core owner corrections 4 (drop_in_place glue tagged rust-alloc)

Lead review for issue 11390. 21 registered node 115 windows (5,572 bytes) carried `dependency: rust-alloc` although
the compiled body their own packet records is `core::ptr::drop_in_place` glue. By the registry rule (drop glue is
rust-core, RE-002-node115-alloc-owner-corrections-4) they are now tagged `rust-core`. No extent, body, relocation,
label, component or credit count changes; the windows stay registered and compared. Both tags are libraries of
issue 11390, so first-party credit is unchanged.

Observed, from check.py; raw output in offline.log
- For 16 windows a JSON record of the same start in the writing packet names an Itanium `_ZN4core3ptr..drop_in_place`
  or v0 `..4core3ptr13drop_in_place` symbol; for 0x148a450 it is the section name.
- For the 4 RE-001-node115-dedup-iter-drops-p02 windows the records hold only the type; the packet matcher match.py
  accepts only `core::ptr::drop_in_place<` symbols, which check.py confirms in the file.
- Each window is registered exactly once, in the shard named in owners.json.

Changed with it, so the packet writers reproduce the new tag
- RE-001-node115-dedup-iter-drops-p02/match.py and RE-001-i11390-p01-base-probe/pack.py.
- RE-001-node115-consensus-row-guard/census.py: its --register now writes 0x27755c0 to dep-rust-core-02.json.
  It was rerun; the row is otherwise identical.
- RE-002-node115-vendored-p05-l1map-callees/census.py: alloc rows that are drop_in_place get rust-core, other alloc
  items stay rust-alloc.
- RE-002-node115-btree-row-maps/packet.json: 6 drop entries. Its census.py --register needs
  work/index/node-115-fde.tsv, which is not available here, so it was not rerun.
- plan.json of the three RE-001-i11390-p03 packets, registered entries only.
- Tests that pinned rust-alloc now expect rust-core for the drop window only: test_dedup_iter_drops_p02_115,
  test_vendored_p05_l1map_callees_115, test_receipt_in_place_collect_115, test_cid_registry_dedup_bulk_push_115.

Not changed
- 0x29e7670, 0x29e8ff0 of RE-002-node115-core-drop-partials and 0x2310210, 0x5956270 of RE-001-i3906-paired-map-cleanup
  are drop_in_place glue tagged rust-alloc too; alloc-owner-corrections-4 left them to their packets. Kept.
- 0x247b8b0 and 0x5249c70 are registered by another packet, map-owner-tree, as BTreeMap::drop; not checked here.
- Windows whose label mentions drop glue but whose item is an alloc function, such as clone_subtree,
  VecDeque::insert_mut, SpecFromIterNested::from_iter and Vec::retain, stay rust-alloc.

Commands: python3 -B check.py, read-only. Raw output in offline.log.
