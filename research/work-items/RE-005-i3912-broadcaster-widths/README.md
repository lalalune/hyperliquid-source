# RE-005 #3912 · Borrowed variant and downstream widths

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
First-party action-wire. Static replay of the independent variant.rs
object under RE-005-node115-delayed-action-wire/broadcaster-variant-placement.
Pin tests.log and result.json, verify the Rust source digest and parse
the nine actual .rela.text.variant entries from the readelf output.

The caller tail-transfers at 0x282f5ac. The selected FDE starts at
0x22ec540 and ends at 0x22ec62a. It sets R15 to the borrowed input
plus one before testing the tag. The two branches pass that pointer
in different registers. The downstream writers supply independent
width controls.

| Tag | Key | Pointer | Writer | Width sites | Bytes |
|---|---|---|---|---|---:|
| 1 | Broadcaster | R8 | 0x2277b70 | 0x2277bc5, 0x2277c1e | 20 |
| 0 | Evm | RSI | 0x298c640 | 0x298c6f7, 0x298c72f | 32 |

Both map failures reach 0x22ec5ec, where the second word is on the
stack. Both key failures reach 0x22ec608 with the second word in RDX.
Check the two helper calls per branch, both failure destinations and
all three literals. The input model defines only tags zero and one.

Select object_hex before placement. It agrees at 204/234 raw bytes
and 198/198 outside the six PLT32 and three PC32 fields. Flip one bit
per offset and require a stable mismatch or changed destination. No
additional placed copy, caller or helper credit. No target execution.

From the root with the pinned index and Capstone

    a=research/work-items/RE-005-i3912-broadcaster-widths
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_broadcaster_widths_115
    python3 tools/byte_window_overlaps.py

Generation used verify.py --emit followed by make catalogue.
