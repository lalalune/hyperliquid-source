# How does compact JSON distinguish an absent account health status?

RE-007 #3916, risk. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x2f0fd90+97 the account writer takes the field at +48, loads
six bytes from 0x643e5a ("health") and calls 0x2ebed90 at +118.
This entry compares a byte with 4. Equality writes null. The other
path calls the [status writer](../RE-007-i3916-risk-serialize-relocations/)
at 0x2edeef0. Its signed table at 0x641f68 resolves as follows.

| Tag | Offset from status writer | String |
| --- | ---: | --- |
| 0 | 20 | fullLiquidatable |
| 1 | 158 | partialLiquidatable |
| 2 | 68 | atRisk |
| 3 | 113 | healthy |

The [probe](probe.rs) uses four unit variants inside an optional
wrapper and keeps the string writer shared. The compiled 474-byte
map entry is the only new window. The near match at 0x25ac3a0
compares against 2 at +168. That fixed-byte difference rejects it.
No status calculation or account behavior is inferred. Next trace
the reader's handling of absent and explicit null values.

Run python3 research/work-items/RE-007-i3916-health-entry/verify.py
from the root with Rust 1.95.0 Linux x86-64 support. The offline
build uses ThinLTO and inline threshold 130. [Records](records.json)
pin ten placements and four table entries. Raw equality is 443/474,
fixed equality is 434/434 and all 474 mutations are rejected.
No captured code runs.
