# RE-009 · #11359 · Tagged and optional delayed-action fields

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The slot 41 action table has twelve more entries with scalar choices
or optional fields. Visitors 0x3bcca10 and 0x44e7a70 write five-way and
six-way ordinals respectively. The former appears both in a list
(index 77) and as the only field under a wrapper (78). The latter is
nested in the 64-byte field of 45 and under one further branch in 83.
The two outer indices therefore cannot use an identical returned tree.

For index 60 the first byte selects one of three alternatives. Only
tag 2 sends the address at 1 and a packed time at 24. The third branch
keeps all tags. Index 67 instead has a word at 16 and an inner choice at
0. Its tag 0 visits the word at 8. The reader rejects out-of-domain
ordinals. Invalid input behavior is a local validation rule.

Run `python3 -B research/work-items/RE-009-node115-delayed-tagged-fields/replay.py`.
The static probe records the descriptor lists or direct calls, replays
60 single inputs, twelve reverse-order repeated groups and four mixed
groups, and saves tree encodings and digests. Calendar cases use the
epoch date and independent second and fraction fields. The Rust tests
also reject thirteen invalid field selections. See `offline.log` for
the missing slot before implementation and the Linux checks.

These comparisons extend exercised slot 41 actions from 54 to 66 of
92. They do not establish native execution or complete state identity.
