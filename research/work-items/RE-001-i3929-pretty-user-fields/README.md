# RE-001 #3929 · Pretty JSON user-list fields

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. Static comparison only.

From the repository root run
`python3 research/work-items/RE-001-i3929-pretty-user-fields/verify.py`.
The script uses rustc +1.95.0, x86_64-unknown-linux-gnu, ThinLTO, 16
codegen units and vendored serde_json 1.0.154. Cargo runs locked and
offline with a no-op linker. The archive contains two compiler sections
before placement. Symbol labels omit compiler hashes and LLVM suffixes.
The object key section is read before that conversion.

| Function | Parent call | Field offset | Literal | Length |
| --- | --- | --- | --- | --- |
| 0x2338870 | 0x22e6d8c | 0x5c8 | spot_dusting_opted_out_users | 28 |
| 0x5aad180 | 0x5a28b1f | 0x100 | non_circulating_users | 21 |

Each wrapper writes the pretty colon and space (0x203a). The out-of-line
values helper puts the serializer first. Direct list serialization
changed fixed bytes at +84, +86, +87 and +89. The shared vector is a
layout witness only. Neither the row type nor the value callee is claimed.

Both literal sections agree with the target strings. Swapping the two
models changes byte +28 outside all fields. Check both dynamic slots,
the unreachable message and serde_json/src/ser.rs at 664:42. Across the
two full FDEs 344/402 raw bytes agree, including all 338 fixed bytes.
Check each of 16 displacements and flip each byte once. Every mutation
changes a fixed byte or a resolved destination. The node is never run.
