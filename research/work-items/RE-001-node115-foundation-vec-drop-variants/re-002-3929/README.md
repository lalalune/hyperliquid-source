# RE-002 #3929 — Vec drop archive ownership

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static test replay on `ee19c82bc912c867409143c5312c06d13ab6e748`.
Original Vec/IntoIter packet revision `cc6f676751ef071ab877268b0db7391ed17bb873`,
wave 3 shard update `bfc405618ae0c9da9dc2ce8cb209dc89e77e0906`.

## Evidence

Run the commands in [before.log](before.log) and [after.log](after.log)
from the repository root after `make index fde-index`. The checkout prefix
was removed from the failure log. Both archives use zero-based indices.
The base test compared indices across archives and failed on the first promotion.

| ELF .text VA, end exclusive | windows.json index / bodies.bin offset | wave 3 comparison.json index / placed.bin offset | Raw equal before / placed |
| --- | --- | --- | --- |
| 0x1c54cc0..0x1c54d82 | 17 / 3303 | 66 / 18698 | 172 / 188 of 194 |
| 0x26b6910..0x26b69d2 | 66 / 7768 | 307 / 92178 | 170 / 194 of 194 |

The field dump gives decimal offset, relocation kind, addend, original,
placed and target bytes, destination VA and mask status. At 0x1c54cc0
the PLT32 fields +49 and +145 still require masks. Both resolve to
0x230ff80. The two allocator GOT slots, unwind call and panic GOT slot
match without masks. At 0x26b6910 all six match, including both calls to
0x230f810. Target file offsets equal VA minus 0x1000 in this section.

All 324 original windows (62,401 bytes) retain six four-byte fields.
152 remain direct. For the other 172 the test binds the prior candidate
to the original archive and the live window to wave 3 by ID, range,
owner, digest, source slice and exact pointer where applicable.
758 fields were placed, leaving 274 original drop fields across 137 windows.
35 windows match in full. This reproduces the existing 29,289 to 32,121
raw-equal bytes over those 33,085 bytes. No coverage change.
All three Vec tests and four wave 3 tests passed. Seven in-memory
corruptions failed as expected, followed by a clean replay.

## Limits

The offline stable 1.97.1 check lacked tikv-jemallocator 0.6.0.
These checks use the committed rustc 1.95.0 objects. The double replay
checks placement determinism only. Repeat the locked offline harness
build with the pinned compiler and dependency cache before integration.
Foundation / rust-core is registry attribution. Original types, callers,
element-drop identities and indirect callee closure remain unproven.
No captured code ran and no gate is requested.
