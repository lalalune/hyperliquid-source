# RE-001 #3929 · Referrer tuple drop across six iterator loops

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static replay of the unregistered row from
RE-004-fees-schedule-drop and the two excluded rows from
RE-004-fees-referrer-bulk. Both earlier packets retain their independent
ThinLTO evidence. All three symbols have identical unplaced bytes.
The three disjoint target bodies have different hashes.

| Drop start | Loop calls | Other use |
|---|---|---|
| 0x3d5b5c0 | 0x3d629dc | |
| 0x3d950f0 | 0x3d821ac, 0x3da6b2c | |
| 0x4535f30 | 0x453022c, 0x458ff7c, 0x458ff9c | 0x4548a8d before resume |

Each loop decrements its count and checks for zero. The LEA saves
the current pointer plus 104 before passing the current row in RDI.
After each call the saved pointer becomes the cursor and the back
edge goes to the decrement. Different register assignments preserve
this sequence. The separate unwind site calls the same third drop
before transferring to 0x63f0a50.

The three displacement sets resolve to two uses of 0x64df4a0 and
one of 0x3905a40 per body. Evaluating any set at either other start
rejects the binding. Each 187-byte FDE has 175 raw and 175/175 stable
bytes equal. One unique compiler byte string and 561 disjoint target
bytes. Require rejection of one bit flip at each byte. No additional
caller credit, domain identity or target execution.

From the repository root with the pinned index and Capstone

    a=research/work-items/RE-001-i3929-referrer-drop-loops
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_referrer_drop_loops_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
