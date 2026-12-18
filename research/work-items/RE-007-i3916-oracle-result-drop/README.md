# RE-007 #3916 — Oracle history result cleanup

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [history reconstruction](../RE-007-risk-oracle-snapshot-json/README.md)
identifies the first reader and two calls into its cleanup. Which bytes
belong to that cleanup, and does the other reader use the same layout?

| History caller | Reader | pxs2 compare | Stack slot | Cleanup FDE | Raw |
|---|---|---|---|---|---|
| 0x1e2aa20 | 0x1f41c00 | 0x1f41d46 | +48 | 0x1d9fd20 | 87/101 |
| 0x3fcae20 | 0x3ff4870 | 0x3ff49bb | +24 | 0x3f29ba0 | 121/139 |

The two callers have the same pattern of repeated targets across 25
direct calls each. Call six reaches the indicated reader. Each caller
passes its slot twice to cleanup and independently calls its error
helper twice. Together with the key and row width this supports the
second history identification. The concrete source types remain open.

NEG of capacity at +16 overflows only for the high-bit sentinel.
On that path the pointer at +0 owns a 40-byte error. The first helper
delegates to 0x1daeb80. The second handles text inline and routes tag
one to 0x3f38b20. Both landing pads free the box before 0x63f0a50.
Otherwise zero capacity skips release and the pointer at +24 is freed
with size (capacity << 5) * 3 through 0x64df4a0 resolving to 0x635de30.

Only the two cleanup bodies count. Static replay checks 208/240 raw,
204/204 outside nine compiler fields, each destination, both LSDA
records and one mutation per byte. No captured code runs. From the
root with the pinned index, Capstone 5.0.7 and Rust 1.95.0 targeting
x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-007-i3916-oracle-result-drop/verify.py
    python3 -m unittest discover -s tests -p test_oracle_result_drop_115.py
