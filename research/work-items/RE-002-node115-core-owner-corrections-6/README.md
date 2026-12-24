RE-002 node 115: rust-core owner corrections 6 (probe drop glue tagged rust-alloc)

Lead review for issue 11390. 73 registered node 115 windows (18,643 bytes) in 43 RE-001-i3929 packets carried
`dependency: rust-alloc` although the compiled body each packet records is `core::ptr::drop_in_place` glue of a probe
stand-in type (v0 symbols such as `_RINvNtC#4core3ptr13drop_in_placeNtC#5probe5OwnerEB33_`, the crate hash written
portably as `C#`). By the registry rule (drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4, which
already retagged the i3929 hse windows) they are now tagged `rust-core`. No extent, body, relocation, label,
component or credit count changes. Both tags are libraries of issue 11390, so only the per-dependency split moves.

The probe types stand in for layouts whose real owner type is not named; the tag follows the glue rule, not a claim
about which crate defines that type. RE-002-node115-core-owner-corrections-4 missed these because its symbol
pattern did not accept the portable `C#` crate hash.

Observed, from check.py; raw output in offline.log
- Each window is registered exactly once, in the shard named in owners.json, tagged rust-core.
- For each window the packet's records.json has a record with the same start whose symbol is drop_in_place glue.

How the change was made, so the packets reproduce it
- In each packet's verify.py the one literal `dependency="rust-alloc"` became `dependency="rust-core"`. A packet was
  taken only if every window it registers is such glue and the literal occurs once.
- Each verify.py was rerun with --emit (needs artifacts/node/115/hl-node and work/index/node-115-fde.tsv). Only the
  packet's own shard changed; records.json, bodies.bin, research/byte-windows.json and offline.log stayed byte-identical
  (apply.log). Each packet's README has a one-line note and its MANIFEST.sha256 was refreshed.
- Each packet's own test was rerun (tests.log).

Not changed: packets that register glue and non-glue windows under one literal, RE-001-i3929-ring96-owner-layers
(2 of 3 glue), RE-001-i3929-row72-owner-switch (1 of 2) and RE-001-i3906-paired-map-cleanup (2 of 4); and
RE-002-node115-core-drop-partials, left to its packet by alloc-owner-corrections-4.

Commands: python3 -B check.py (read-only). Raw output in offline.log, apply.log and tests.log. MIT.
