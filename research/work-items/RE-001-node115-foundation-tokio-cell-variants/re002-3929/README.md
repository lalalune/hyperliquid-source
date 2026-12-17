# RE-002 #3929 · Tokio Cell relocation ownership

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static checks only. Foundation allocation, vendored-crates dependency.

## Evidence

`before.log` reproduces the failed pointer check on
`0b77aa17e1652ebc341d2cbe7e65e028b027ce86` (checkout prefix redacted).
Registry change `bfc405618ae0c9da9dc2ce8cb209dc89e77e0906` promoted four
shutdown windows. The test used the Tokio index against the active Wave 3
archive. Each original entry survives under `prior_candidate`. Comparing the
94 entries in `research/byte-windows/foundation-tokio-cell-variants.json`
after selecting that prior where present gave 94 exact matches to the shard
at `2ee1e2d53b5fa43d17e4e6797b95af3636b38759`.

All four ELF VAs have 262-byte .text extents in `make fde-index`.
Offsets are decimal within each distinct archive. Counts describe existing
candidates and give no additional coverage.

| VA | windows.json index / bodies.bin offset | Wave 3 comparison.json index / placed.bin offset | Raw equal before / placed | Fields placed / remaining |
| --- | --- | --- | --- | --- |
| 0x1488e60 | 22 / 35420 | 5 / 987 | 220 / 240 | 5 / 6 |
| 0x1489190 | 24 / 31304 | 6 / 1249 | 220 / 246 | 7 / 4 |
| 0x1489c10 | 26 / 31304 | 7 / 1511 | 220 / 246 | 7 / 4 |
| 0x1489e20 | 27 / 27968 | 8 / 1773 | 220 / 240 | 5 / 6 |

The original comparison masks eleven four-byte fields per shutdown body.
Wave 3 places offsets 197, 204, 215, 224 and 231, plus 111 and 153 for
records 6 and 7. Only those fields may differ between archives. The placed
comparison masks only the remaining fields and rejects flipping the first
placed bit. The original non-relocation corruption, bindings, callee and
FDE checks still run for all 94 windows. The four rejected candidates in
`windows.json` remain excluded.

`after.log` records commands and output. The combined suite passed at
`63efc7e9975c43f81a16594e2db8437f2470d164` with this test change.
The final transient control run called the binding test after each separate
in-memory mutation per VA, restoring the original registry entry each time.
It swapped each pointer index for the other archive's index, incremented
each source offset by one, substituted the original source path for the
placed path, and changed the live dependency to first-party. All 24 failed
as expected. The unchanged replay passed.

## Limits

The locked offline stable build lacked tikv-jemallocator 0.6.0 (exit 101).
These checks use the committed rustc 1.95.0 object excerpts. The deterministic
Wave 3 placement replay does not rebuild Rust. A fresh pinned harness build
remains for integration. Original future types, direct callee identities and
caller ownership remain unverified. No gate change.
