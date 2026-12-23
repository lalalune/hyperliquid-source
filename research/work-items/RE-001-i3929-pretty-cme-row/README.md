# How does the pretty c/m/e writer share numeric delegates?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The sequence collector at 0x5059500 calls 0x5b06790 at +1005.
This entry passes the base, +8 and +16 to three field calls.
The one-byte keys resolve to c, m and e. The first two calls use
0x507d0f0 and its digit helper 0x4dfe400. The last uses 0x5068480
and 0x54282a0. Both delegates call 0x510d230 for key output.
The close path tests bit zero at +192 before checking the formatter
state and calling 0x5b56530. A wrong mask fails at +196.

The [probe](probe.rs) models two counters and one bare u64. The
[build](verify.py) uses a temporary serde_json 1.0.154 copy with
syntax errors out of line and a pretty close specialization for
the [borrowed vector sink](../RE-011-evm-pretty-transfer-5af7500/writer.rs).
It consumes the compound and matches a mutable borrow. Taking just
a mutable reference gave a byte comparison with differences at
+192, +193 and +196. Only the 316-byte entry receives credit.
Counter identity is inferred. Next check field widths in the reader.

Run python3 research/work-items/RE-001-i3929-pretty-cme-row/verify.py
from the root with Rust 1.95.0 for Linux x86-64. The offline build
uses ThinLTO and inline threshold 130. [Records](records.json)
show 276/316 raw, 272/272 fixed, 11 placements and 316 mutations.
No captured code runs.
