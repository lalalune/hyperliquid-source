# Which records share the timestamp formatter at 0x1598fd0?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Parent | First field | Second field | Extent |
| --- | --- | --- | --- | ---: |
| 0x1509140 | 0x159acd0 | until | required_matches | 701 |
| 0x1509820 | 0x159b130 | code_location | last_seen_before | 693 |

Each parent passes rbp as the serializer at +364 and calls its
row at +367. In the first writer the timestamp goes through
0x1598fd0 at +191, before the collection at 0x159bac0. In the
second writer a string goes through 0x159c760 before the timestamp
call at +236. Both use the field at row+24 for the time. These
orders explain the different positions of the key and time calls.

The [probe](probe.rs) tests a NaiveDateTime layout, a vector of
strings and a string. It keeps Error::syntax outlined in a temporary
serde_json copy and uses inline threshold 250. Actual dependency
flags and the meaning of the time bounds remain open. The controls
0x2c78f10 and 0x276be50 each differ at three fixed bytes. Only
the two new row writers are registered. Next check how their
readers handle missing times.

Run python3 research/work-items/RE-001-i3929-pretty-time-pair/verify.py
from the root with Rust 1.95.0 for Linux x86-64. [Records](records.json)
show 1,252/1,394 raw and 1,246/1,246 fixed bytes equal. The verifier
checks 37 placements and 1,394 mutations. No node code runs.
