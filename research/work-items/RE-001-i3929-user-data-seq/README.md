# Where does user_to_data enter pretty JSON sequence formatting?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Field writer | Parent | Key bytes | Key writer | Sequence |
| --- | --- | --- | --- | --- |
| 0x2d17060 | 0x282d370 | 0x616a4c | 0x26077c0 | 0x25703f0 |
| 0x517e510 | 0x5b66240 | 0x91e9eb | 0x510d230 | 0x505b940 |

Both parents emit colon and space at +70 and call the child at +90.
Each child emits an object and supplies twelve bytes to its key writer
at +99. The call at +166 reaches a [known sequence collector](../RE-002-i3929-json-collect-seq-p10/).
Each collector emits an opening bracket at +73 and multiplies the row
count by 112 at +93. This ties the two copies to the same field layout.
Only the two 607-byte child bodies receive credit.

The [probe](probe.rs) uses an IndexMap serialized as pairs. Its payload
types are layout stand-ins. A second record keeps several key uses in
the build to reproduce the outlined key helper. The tracker writer
at 0x4d7dbd0 differs at fixed byte +95 because user_trackers needs
thirteen bytes. The next question is the concrete value type.

Run python3 research/work-items/RE-001-i3929-user-data-seq/verify.py
from the root with Rust 1.95.0 and the x86-64 Linux target. ThinLTO
uses an inline threshold of 450. No captured code runs. [Records](records.json)
check 32 placements, 1,214 mutations, 1,091/1,214 raw bytes and
1,086/1,086 fixed bytes. The original compiler flags remain unknown.
