# RE-004 #3908 · Shared replacement across two entry layouts

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Offline replay of the first two support records from
[RE-004-keyed-retention-115](../RE-004-keyed-retention-115/README.md).
That analysis registered the caller at 0x44732a0. Its pinned records.json
contains both unplaced rustc 1.95.0 ThinLTO sections from the seven-unit
build. No captured code ran.

Five registered callers reach the Rayon bridge at 0x3ec18c0. The
replacement at 0x3674a40 is shared beyond that specialization. Each
caller loads the bound through R15 and passes RBX as the destination.
The immediate in the split multiply independently checks the serial
increment. All offsets and widths below are in bytes.

| Call | Field | Serial step | Split multiplier |
|---|---:|---:|---:|
| 0x3ec1906 | 40 | 152 | 152 |
| 0x3ec1a66 | 32 | 112 | 112 |
| 0x3ddbc46 | 32 | 112 | 112 |

Thus the replacement alone cannot identify the enclosing row. Both
the normal exit at +195 and the landing pad at +225 copy the two
16-byte halves from stack offsets 16 and 32 back to the same field.
The two 112-byte specializations are controls only. Domain names and
scheduler behavior remain unresolved.

Register the complete 343-byte bridge under foundation / vendored-crates
(315 raw and 315/315 stable) and the 250-byte replacement under assets
(236 raw and 234/234 stable). Require all eleven destinations, three
relative bindings, unchanged branches and rejection of all 593 one-bit
mutations. No placement or whole-program claim.

From the root with the pinned index and Capstone

    a=research/work-items/RE-004-i3908-retention-entry-layouts
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_retention_entry_layouts_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit and make catalogue.
