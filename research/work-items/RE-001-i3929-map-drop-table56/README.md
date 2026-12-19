# RE-001 #3929 · Two MessagePack map result dispatch tables

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. The two independent FDEs below share six call
destinations. The seventh field selects a different table at each site.

| Reader | Calls | Cleanup | Table |
| --- | --- | --- | --- |
| 0x33c1930 | 0x33c2ab5, 0x33c2ac7, 0x33c2b15 | 0x30051b0 | 0x656258 |
| 0x31fcd00 | 0x31fd4c8, 0x31fd4f9, 0x31fd506 | 0x3014aa0 | 0x657838 |

Reuse the [map consumers](../RE-001-node115-json-row96/build.sh) and
[allocator and error retention](../RE-001-node115-foundation-smallmap-result-drops/harness/).
Switch to rmp-serde 1.3.0 and compile offline with the repository's
vendor directories, rustc +1.95.0, ThinLTO, 16 codegen units and
x86_64-unknown-linux-gnu. The linker is replaced with true.

Three 265-byte symbols have identical unplaced bodies. They include
24-byte and 32-byte keys with corresponding 32-byte and 24-byte
values. Both cleanup multipliers are 56. The two deque loops in
0x458ce60 advance by 56. Symbol order is for stable replay only.
The original types cannot be inferred from those widths alone.

Each object table has seven PC32 relocations. Subtract the field
offset from the addend to recover the local label. In the node,
add the signed word to the table base and subtract the function
start. Both computations give +50 for tags 0 and 1, +223 for tags
2 through 4 and +144 for tags 5 and 6. Validate each instruction
boundary. The two tables are excluded from byte credit.

478 raw and 474/474 stable bytes agree. Resolve fourteen fields and
check a mutation at each of the 530 byte positions. Static evidence only.

From the repository root with the pinned index and Capstone

    a=research/work-items/RE-001-i3929-map-drop-table56
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_map_drop_table56_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
