RE-002 node 115: rust-core owner corrections 5 (an alloc item tagged rust-core)

Lead review for issue 11390. One registered node 115 window, node115-harness-units-b-51d3e30 (705 bytes), carried
`dependency: rust-core` although the compiled symbol its own packet records is
`_ZN5alloc11collections5btree3map25BTreeMap$LT$K$C$V$C$A$GT$6insert17h045f85b969b710f9E`, an alloc item. By the
registry rule (a window belongs to the crate that defines its function item, RE-002-node115-alloc-owner-corrections-2)
it is now tagged `rust-alloc`. No extent, body, relocation, label, component or credit count changes. Both tags are
libraries of issue 11390.

Observed, from check.py; raw output in offline.log
- The window is registered exactly once, in harness-units-b.json, now tagged rust-alloc.
- census.json of RE-001-node115-harness-units-b has a record with the same start whose symbol starts with _ZN5alloc.

Found by a registry scan (2026-12-24) of node 115 windows tagged rust-core whose label names an alloc:: or std:: item;
this was the only hit. The reverse scan (drop_in_place glue tagged rust-alloc or rust-std) leaves 21 hits, all kept:
19 are drop glue of std types inside the published libstd objects (tagged with the type's crate, the third-party drop
glue convention in RE-002-node115-alloc-owner-corrections-4), and 0x29e7670,
0x29e8ff0 belong to RE-002-node115-core-drop-partials, which alloc-owner-corrections-4 left to their packet.

Changed with it, so the packet reproduces the new tag
- RE-001-node115-harness-units-b/targets.json and census.json (records[24]); its census.py copies the tag from
  targets.json. census.py was not rerun: it needs the harness builds named in plan.tsv.
- The packet's README, offline.log and MANIFEST.sha256, and its census.json pin in research/byte-windows.json.

Commands: python3 -B check.py and python3 -B scan.py (registry scan; after this fix it prints 21 and 0), both read-only. Raw output in offline.log. MIT.
