# RE-001 #3929 · Per-user Rayon partition descriptors

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. Static replay of the 318-byte callback
from RE-001-node115-l1-ownership/order/risk.json. The original risk.py
runs the RE-007-node115-part-risk-29-proof Rust 1.95.0 ThinLTO build
with four codegen units. The verifier pins the unplaced section hash
in risk.log and retains the symbol fragment from the earlier proof.

The registered caller at 0x3bfa110 reads base and count at +888 and
+896. It passes the count in RDX and stores it at stack +64 before
passing stack +48 as RDI. Thus the callback's load [RDI+16] receives
the same count. It halves this value in R13, subtracts it from R14
and guards against underflow before scaling the half by 112.

| Descriptor slots relative to RSP | Base | Count | Captures |
|---|---|---|---|
| +64 through +88 | RBX + 112 × floor(n/2) | n − floor(n/2) | R15, R12 |
| +112 through +136 | RBX | floor(n/2) | R15, R12 |

Verify all eight stores and the worker call at 0x3ddbc2c. For counts
1 through 257 the two ranges in address order visit exactly the serial
offsets 32 + 112 × i. This arithmetic check makes no scheduling claim.
The serial call at 0x3ddbc46 reaches the replacement also used in
the 152-byte entry path. Its shared use leaves domain ownership open.
Only the Rayon callback at 0x3ddbb40..0x3ddbc7e is selected.

290/318 raw and 290/290 stable bytes agree. Check seven destinations
and flip one bit per byte, requiring a mismatch or a changed edge.
No target execution, transitive helper credit or linked placement claim.

From the repository root with the pinned index and Capstone

    a=research/work-items/RE-001-i3929-rayon-user-partition
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_rayon_user_partition_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
