# OpenOrderTracker named MessagePack writers

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Run `python3 research/work-items/RE-006-i3915-tracker-writers/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. A temporary copy of the
[p19 harness](../RE-002-node115-p19-l1map-rmp-encoders/harness/)
adds a derived one-field struct, with the named borrowed serializer
retained by address. Build locked and offline with ThinLTO and import
limit 50. The linker is a no-op. The shared harness pins rmp 0.8.15
since 006d790953, so this build does too. The bodies and records are
byte-identical to those of the earlier rmp 0.8.14 build.

| Parent call | Writer | user_to_data | Sequence |
|---|---|---|---|
| 0x2750569 | 0x2d172c0 | 0x616a4c | 0x22137b0 |
| 0x5aecbb9 | 0x517e770 | 0x91e9eb | 0x527fcf0 |

Both parents write open_order_tracker, then pass the field at +168.
See the [reader analysis](../RE-006-open-orders-1a90990/).
Check the object literal and the matching map, array, string and
sequence destinations. The sequence helpers multiply by 112. The
probe uses a vector of padded pairs to model the stride. No original
collection or inner field types are inferred.

408/444 raw, 404/404 outside ten placements. A single bit flip at
each offset must change the fixed comparison or an edge. The
[deposit writer](../RE-001-node115-hip3-backstop-writers/) fails at
+121, the key length. Only the two 222-byte functions receive credit.
