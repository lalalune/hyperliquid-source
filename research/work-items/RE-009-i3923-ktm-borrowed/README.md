# Borrowed ktm row writers

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Group | Collector | Call | Row | Bucket helper |
|---|---|---|---|---|
| 0x366fbf0 | 0x4164dc0 | 0x4165178 | 0x3673160 | 0x4229ed0 |
| 0x50bba10 | 0x528e010 | 0x528e3e0 | 0x5a03630 | 0x5617020 |

Each group loads ktm before the collector call at +360, followed by
utl, roc and pxdg. Check these parent keys and both calls in each
chain. The rows serialize v, m and b. Only the row writers count.
Each row has ten call destinations and three literals. Check all by
position.

Run `python3 research/work-items/RE-009-i3923-ktm-borrowed/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. The offline build substitutes L1Map for
LocalL1Map in the [row harness](../RE-009-i3923-risk-oracle-ror-vmb-115/)
with vendored serde 1.0.229, rmp 0.8.14, rmp-serde 1.3.0 and the
[tracker allocator](../RE-006-i3915-tracker-writers/probe.rs).
The same-crate control at 0x2d21190 differs at +116 and +117.
The external model produces cmp 1 and jne. Crate identity is unknown.

1485/1578 raw, 1474/1474 fixed. All 26 placements are checked.
Each single bit flip must change a destination or fail comparison.
