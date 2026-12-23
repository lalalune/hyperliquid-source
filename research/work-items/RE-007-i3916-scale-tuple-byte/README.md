# Scale tuple rejection and the optional scalar

RE-007 #3916. Risk, Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Reader | Caller | Expected table | Formatter |
| --- | --- | --- | --- |
| 0x25df300 | 0x233f930 | 0x6431fb0 | 0x25ebcc0 |
| 0x46a79a0 | 0x3b6d680 | 0x6490610 | 0x46de1d0 |
| 0x50bee80 | 0x4e17120 | 0x64a0180 | 0x50d9400 |

The [sequence decoder](../RE-007-risk-usdc-scale-decoder/) established
the f64 and Token tuple. This probe reuses that MIT model with a
U8Deserializer. Each caller has an empty branch setting tag 9. On the
nonempty branch it passes a byte at +74 and tests the returned tag at
+79. For tag 9 the caller writes presence 1 at +94.

Inside each reader the custom error call follows the expectation
“tuple struct UsdcNtlScaleSerde”. The generated code still tests the
temporary at +110. A tag of 9 copies a scalar, while the alternate
branch copies both 16-byte halves of the error. These instructions
do not prove that an invalid byte can produce a successful scalar.

The table, display shim and custom error routine change between copies.
Rotating the destinations leaves the masked comparison intact and fails
indices 0, 2 and 4. All 15 placements and 498 single-byte mutations are
checked. 440/498 bytes agree raw, 438/438 outside the relocation fields.
The three complete 166-byte bodies add no coverage (registry note below).

Run `python3 research/work-items/RE-007-i3916-scale-tuple-byte/verify.py`
from the indexed root with Capstone and Rust 1.95.0 for Linux x86-64.
Compilation is offline, locked and uses ThinLTO with 16 codegen units
and a no-op linker. Neither probe nor node runs.

Registry note (2026-12-23). RE-002-node115-p11-usdc-scale-u8 registered the three
readers first, so merge 1413e84b67 dropped this packet's windows.
verify.py still compares and records every function above. Where another packet
registers one, it requires that window to have the same extent and to match #115
outside its relocations, and adds no second window.
This packet registers none.
