# RE-001 #3929 · Owning map iterator with an 88-byte ring row

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Adapt the MIT iterator model and two retention
functions from [the 56-byte probe](../RE-001-node115-foundation-l1map-owned-iter-drop/).
Use a sized allocator shim for code generation. No linking, target
execution or runtime allocator claim.

| Caller site | Cleanup | Slice drop | Tree iterator |
| --- | --- | --- | --- |
| 0x2cf9c0d | 0x2de2350 | 0x24abca0 | 0x2483990 |
| 0x3bcad32 | 0x3cf6660 | 0x452d3a0 | 0x3938810 |

Tag 2 selects the ring. Two calls handle the split slices and the
third handles cleanup after an unwind. Both slice walkers advance
r14 by 88 at +19 and +32. Both release paths compute capacity times
88. The other variant tail jumps to the tree iterator.

Use rustc +1.95.0 for x86_64-unknown-linux-gnu with ThinLTO and
16 codegen units. Changing a seven-word key to three words in the
model reproduces the old 56-byte instances at 0x29e94b0 and 0x3cf7320.
Against the two new bodies it fails exactly at +99, +130 and +192,
the split address and two allocation sizes. The model establishes
combined row width only. Key and value types remain open.

The two 218-byte extents agree at 375 raw bytes and all 372 stable
bytes. Resolve 16 fields and two dynamic slots and test one bit change
at every byte. No credit for the callers, controls or callees.

From the repository root with Capstone and the pinned index

    a=research/work-items/RE-001-i3929-owned-map-row88
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_owned_map_row88_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
