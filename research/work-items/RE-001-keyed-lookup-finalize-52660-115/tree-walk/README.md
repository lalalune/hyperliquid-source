# RE-001 #3906 · Keyed lookup with absent output or tree links

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[The full 261-byte lookup](../lookup.txt) tests RCX and R8 at
0x5d52672 and 0x5d52678. If either output pointer is absent it returns
zero at 0x5d52699, before any use of the key at 0x5d526a0. With both
outputs present, a null key remains outside the lookup model's domain.
The [wrapper](../wrapper.txt) has its own key test.

After acquiring at 0x5d526b8 the lookup reads the root at key +0xcb0.
The null-root branch at 0x5d526ce reaches release directly. The left and
right link tests at 0x5d526f1 and 0x5d52707 instead reach 0x5d52718 on a
null link. This preserves any candidate already recorded in RSI. At
0x5d52721 an unsigned strict upper limit controls the output write and
payload call. A hit and a miss each have one release.

[Before this change](before.log), on the model in da1e4879c7, a zero root,
a left link of 2^64 and a zero right link each raised an attribute error.
A missing output with a missing key incorrectly raised before returning
zero. [Replay results](offline.log) include both output combinations,
the empty tree, no candidate, an earlier candidate followed by an absent
right child, and both endpoints of [3, 5). Each case checks the observed
writes and call sequence. Only None and exact integers wrapping to zero
represent null links. Opaque live objects still supply their fields.

Run from the repository root.

```sh
python3 -B tests/test_keyed_lookup_finalize_52660_115.py
python3 -B research/work-items/RE-001-keyed-lookup-finalize-52660-115/verify.py
```

The parent verifier checks the pinned input, FDEs, fresh disassembly,
callers and model. The callee implementations and malformed trees remain
outside this comparison.
