# RE-012 · Connection map ownership on allocation failure

Node-runtime / rust-alloc, #3927. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The two [connection constructors](../RE-012-i3927-node-runtime-first-party-logic-wave14/README.md)
share a cleanup when the 56-byte allocation fails. In both exception
tables a4 03 10 92 04 00 covers offsets [420,436) with pad +530.
The pad saves the exception and passes RSP+40 to 0x2aa69c0.

| Constructor | LSDA | Cleanup call |
|---|---|---|
| 0x2ad4dc0 | 0x25dac0 | 0x2ad4fda |
| 0x2ad5020 | 0x25db08 | 0x2ad523a |

At +24 the high-bit-only sentinel selects a tail call on +32. The local
206-byte tree function matches 0x247b3b0 outside its six fields. Other
valid capacities select the deque at +24. The protected call to
0x2501670 drops rows. Normal and exceptional exits both scale nonzero
capacity by 176 and free the backing storage. The local split-slice
model is 265 bytes against 281. Replay verifies the prior deque record
and resolves all nine destinations. Neither callee adds coverage.

Opt-level 2 changes bytes 49..59 and 87..97 (half-open). At level 3
the 113-byte wrapper matches 93 bytes directly and all 93 outside five
compiler fields. Flipping each byte must alter an edge or break comparison.
The key and payload are layout witnesses. Recovering the exact deque
split and element types remains open.

From the repository root with Rust 1.95.0, x86_64-unknown-linux-gnu,
Capstone 5.0.7 and the pinned index, run

    python3 research/work-items/RE-012-i3927-connection-map-drop/verify.py
    python3 -m unittest discover -s tests -p test_connection_map_drop_115.py

Only compiler objects are inspected. The row hook is unresolved by design.
No captured executable runs.
