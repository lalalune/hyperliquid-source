# Wide sorted iterator cleanup

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core.

Run `python3 research/work-items/RE-001-i3929-dedup-wide/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Compile two construction cases from the
[library](../RE-001-node115-alt-l1map-library/) with the workspace
jem_abi stand-in. Only the layout of the outer cleanup is inferred.

| Call | Cleanup | Iterator / stride | Pending value | Value cleanup |
|---|---|---|---|---|
| 0x1d09a29 | 0x1c577e0 | 0x2825260 / 176 | +8 | 0x1c5cef0 |
| 0x4d0b610 | 0x4c2ea90 | 0x59d5930 / 200 | +24 | 0x4c321d0 |

The iterator offset matches the multiplier at +86 in its destructor.
Both normal and unwind paths test the same pending value and dispatch
to the same helper. Exchanging layouts fails at +21, +33, +45, +65
and +71. No helper receives credit. 158/188 raw, 148/148 fixed.
Check ten placements and one mutation at every offset.
