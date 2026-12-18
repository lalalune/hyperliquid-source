# RE-001 #3906 — Inline MessagePack error locations

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Where is the error when the success condition fails? Each conditional
tail passes the original pointer to its registered success child. The
error path dispatches on a byte at a layout-specific offset and passes
the address eight bytes further to the IO drop at 0x3025e80 for tags
0 and 1. That address differs from the by-value IO paths in other builds.

| FDE | Error condition | Error byte | Success |
|---|---|---|---|
| 0x3005e40 | first dword 134 | +8 | 0x302c170 |
| 0x30214d0 / 0x3022d00 | first dword 135 | +8 | 0x301a910 |
| 0x30135b0 / 0x3013600 | high-bit sentinel at +24 | +32 | 0x3002e80 / 0x3002f50 |
| 0x3033ff0 / 0x3034040 | high-bit sentinel at +160 / +144 | +0 | 0x3026240 / 0x3026300 |

The first layout has 34 distinct callers. Each other wrapper has one
checked reader. Each passes three stack arguments. The Rust template
substitutes the condition and error word index. The first rel32 is a
conditional branch, checked against its destination separately from
local branches. Concrete success types remain unknown.

Replay checks 120 sites, 49 signed table entries, existing child
digests and a mutation per byte. Seven complete bodies match 384/487
raw and 375/375 outside 28 fields. No table or child credit. No node
code runs. From the root with Capstone 5.0.7, the pinned index and
Rust 1.95.0 x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-001-i3906-rmp-error-location/verify.py
    python3 -m unittest discover -s tests -p test_rmp_error_location_115.py
