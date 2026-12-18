# RE-002 · Wave 13 reader references after the alternate action rebuild

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The updated RE-010 alternate action comparison changed the source and
record indices for 11 existing references. The old pin caused the
collision scan to count all 11 as new, starting at 0x233cf90.
[Offline replay](offline.log) compares the prior input from `28db14324b`
with `9b586d10f9`. Source 1191 moved to 1226. Source 1207 moved to
1242 and its referred symbol names changed. The offsets, body hashes,
extents, relocations and target identities used here stayed equal.

Run the two enclosing replay scripts from the repository root with
`python3 -B`. The new Wave 13 ledger checks every row under the current
digest. Substituting only the old record and source indices from the
table in the log reproduces the previous full ledger SHA-256. Both
observations remain available. The mapping does not establish the
identity of any callee or add a comparison window.
