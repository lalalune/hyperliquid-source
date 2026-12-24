RE-002 node 115: rust-core owner corrections 7 (drop glue in mixed probe packets)

Lead review for issue 11390, follow-up to RE-002-node115-core-owner-corrections-6. Three packets register drop glue and
other functions under one `dependency="rust-alloc"` literal, so corrections 6 left them out. Their writers now pick the
tag from the compiled symbol: `core::ptr::drop_in_place` glue gets rust-core, everything else keeps rust-alloc.
5 windows (1,436 bytes) change tag; no extent, body, relocation, label, component or credit count changes.

| Packet | Now rust-core | Kept rust-alloc |
| --- | --- | --- |
| RE-001-i3929-ring96-owner-layers | 0x5945290 (327), 0x22fcb30 (422) | 0x2326c10, `<Vec<probe::Large> as Drop>::drop` |
| RE-001-i3929-row72-owner-switch | 0x3d87060 (453) | 0x3d62670, `<probe::Cursor<Row> as Drop>::drop` (stand-in type, owner unknown) |
| RE-001-i3906-paired-map-cleanup | 0x2310210 (117), 0x5956270 (117) | 0x2310290, 0x59562f0 (parent functions, owner unknown) |

Observed: check.py (same checker as corrections 6) finds each window once, in its shard, tagged rust-core, with a
drop_in_place symbol in its packet's records.json. Each verify.py --emit run printed output byte-identical to the
packet's offline.log, and only the three shard files changed (apply.log). Each packet's own test was rerun (tests.log).

Commands: python3 -B check.py (read-only). Raw output in offline.log, apply.log and tests.log. MIT.
