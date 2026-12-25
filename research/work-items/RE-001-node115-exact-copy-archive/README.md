# RE-001 #17906 · Archived copies whose records had moved

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

`RE-001-node115-exact-copy-registration` rewrites `strict.json`, `differing.json`
and both `placed-*.bin` files each time the copy search runs. When another packet
replaces a copy, its window keeps the older comparison as `prior_candidate`. That
row still pointed into the rewritten files by number, so after a rerun it named
another function's record, or bytes that no longer had the recorded digest.

17 archived rows were affected. Each original record was found in Git history at
the revision and index listed in `records.json`, with the same extent. 14 bodies
came from the same revision. The other three already lived in
`RE-005-i3907-serialization-call-bindings/prior.bin`. All 17 bodies have the
digest that the archived row recorded.

Six more rows had moved by 2026-12-25 and were restored the same way: the copies
0x43bdc90, 0x4eccb60 and 0x5a8f9f0 that RE-002-node115-tokio-alloy-trie-bufmut
linked in place, 0x2454c10 and 0x2454d90 that RE-002-node115-p07-book-user-states
matched, and 0x543c4f0 that RE-007-i3920-ownership-decisions moved. They are
records 17 to 22.

A rerun can also replace a record by one for another body of the same function,
at the same index. 3b246a1f74 did that to 0x43bdc90, 0x4eccb60 and 0x5a8f9f0.
Records 18 to 20 at first had the relocation rows of those later records, which
mark the call at offset 59 `filled_in_source` although it is empty in the archived
body. They now have the rows of d3aa844a4a, the commit that archived the copies.
Record 23, 0x5bd0470, is the same case. Its archived row still pointed at the live
record, which 7e19153046 had replaced by one for another body (457 equal bytes
instead of 466). The original comes from 026370c612.

`bodies.bin` and `records.json` hold all 24 here, where no job rewrites them:
7,399 bytes, 7,170 equal to #115 with the operands placed then, and no difference
outside the listed relocation fields. The rows now point here. The live windows,
their owners and their byte credit are unchanged.

`verify.py` repeats the comparisons and refuses an empty field that is marked
`filled_in_source`. It also checks every archived row in the registry that points
here or into the live copy tables: the record must have the row's extent and the
digest of its body. So a later rerun that moves or replaces a record is reported.
