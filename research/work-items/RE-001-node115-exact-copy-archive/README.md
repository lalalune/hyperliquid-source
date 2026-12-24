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

`bodies.bin` and `records.json` hold them here, where no job rewrites them:
5,909 bytes, 5,771 equal to #115 with the operands placed then, and no difference
outside the listed relocation fields. The rows now point here. The live windows,
their owners and their byte credit are unchanged.

`verify.py` repeats the comparisons. It also checks every archived row in the
registry that points here or into the live copy tables, so a later rerun that
moves a record is reported.
