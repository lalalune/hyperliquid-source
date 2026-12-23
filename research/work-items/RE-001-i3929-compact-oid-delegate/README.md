# Does the oid entry pass a full word to the decimal writer?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x2f160c0 the key load at +8, length three and tail at +20
select 0x2ebb830. The entry calls the escape routine at +102.
At +169 it loads a full word into rsi before calling 0x2ee1ee0
at +172. That 434-byte routine starts with a 20-byte digit budget,
uses 10000 at +87 and shares the output growth target 0x2ef3770.
Only the 387-byte entry is new coverage.

The [probe](probe.rs) keeps neighboring option writers to share
key handling. The [build](verify.py) appends a specialization to
a temporary copy of serde_json 1.0.154. It uses the existing key
path, reserves a byte for the colon and delegates decimal output
to CompactFormatter through a generic out-of-line function. This
models an infallible Vec sink. The original source and domain type
remain unknown. Using the ordinary formatter for the separator
in the initial specialization produced 385 bytes. Narrowing the
load in a separate negative control fails at byte 169.
Next compare the corresponding reader's accepted integer range.

Run python3 research/work-items/RE-001-i3929-compact-oid-delegate/verify.py
from the root with Rust 1.95.0 for Linux x86-64. The offline build
uses ThinLTO and inline threshold 230. [Records](records.json)
show 358/387 raw, 351/351 fixed, nine placements and 387 mutations.
No captured code runs.
