# RE-010 #3914 · Fourth positional L1 field

Component l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 9ccacab9fa43cad7ff47ea6de75ac8fe1b732f78.
Run from repository root
`bash research/work-items/RE-004-node115-nonce-key-decode/positional-nonce/replay.sh`.
Only independently built Rust runs. The named-nonce-field replay supplies
downstream checks and readelf FDEs. offline.log retains versions, source and
lock hashes, raw bytes, ELF VAs (.text offset VA minus 4096) and metrics.

## Observations and inference

Within 0x1ed1180..0x1ed3f0e the array path initializes the descriptor at
rsp+0x1d0 with first set. Five calls to 0x1dbe700 reuse it. Following the
present branches, the first three consumers are 0x1e363c0, 0x1e2c090 and
0x1e30f40. Successful first lookahead clears first. At 0x1ed23fa error
bypasses the nonce decoder. Otherwise byte +1 selects absence or a fourth
value. The call at 0x1ed2a5b targets the same array function as named
dispatch at 0x1ed1953. Its 2^63 sentinel branches to cleanup. Success stages
72 bytes at rsp+0x40. Absence calls 0x29af3c0 and sets capacity and length
to zero with pointer word 8. Both reach the fifth probe at 0x1ed2df1.
The collection goes to rsp+0x318, offset 216 in the 288-byte copy source.
The field identity follows from shared decoder and layout with the named path.

## Comparison and limits

Previously only named dispatch and stand-alone arrays were available.
src/node115-nonce-key-decode/sequence.rs now shares delimiter handling
between the collection and read_positional_nonce. The release probe varies
both bytes before a fixed []] suffix at mode zero and depth two. All 65536
prefix results match the static branch projection including consumed counts
on success. Requiring presence changes 260, accepting trailing comma changes
one. Fifteen debug and release tests, formatting and Clippy passed.
Baseline make verify reports src/node115-risk-candidate-scan/lib.rs digest
mismatch and make catalogue-check reports stale README.md.

Assumes three prior values, successful allocation and normal helper returns.
No parent close, sibling parsing, hash state, native error ABI, two-build
byte comparison, normalization masks, registration or gate claimed.
Next recover parent arity, close and error precedence across sibling calls.
