# RE-001 #3929 · Four one-character MessagePack fields

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. Only the four 167-byte wrappers are claimed.

| Field | Parent call | Key | Tail destination | Both reserve calls |
| --- | --- | --- | --- | --- |
| 0x293d490 | 0x2892e59 | t | 0x25dad80 | 0x231e050 |
| 0x3d37600 | 0x3be3059 | t | 0x44983a0 | 0x43bd910 |
| 0x44fa140 | 0x4499e1b | c | 0x449a870 | 0x43bd910 |
| 0x520c9e0 | 0x5194a16 | c | 0x5195870 | 0x5963a10 |

Run `python3 research/work-items/RE-001-i3929-short-field-pair/verify.py`
from the root. Reuse the [tracker build](../RE-007-i3920-tracker-bool-field/build.py)
with rustc +1.95.0, x86_64-unknown-linux-gnu, two codegen units, opt-level
2 and argument promotion. Recompile the library changing only the key.
Strip local compiler hashes and LLVM suffixes in symbol labels. The
archive comes from unplaced objects. The node is never executed.

Tif provides a by-reference Serialize argument and an out-of-line
value call in this probe. The actual target callees differ. The t
parents pass rsp+0x60 and the 835-byte targets write limit and parts
of tif and trigger. The c parents pass r15+0x20 and the 1370-byte
targets contain the t, S, r, s and l writes. Check those instructions
separately. The source value type and callee equivalence are unresolved.

The wrong key changes byte +49, outside the three displacements.
625/668 raw bytes and all 620 fixed bytes agree. Each single-byte
mutation changes a fixed byte or a resolved destination.
