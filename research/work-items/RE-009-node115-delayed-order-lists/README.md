# RE-009 · #11359 · Shared 56-byte delayed records

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Visitor 0x3d1da80 accepts the 56 bytes after the 24-byte prefix in
action 12. In 2 the pair is repeated in 80-byte vector elements. In
14 the vector consists solely of 56-byte items. The first five lists
of each item take fields from offsets 32, 53, 16, 24 and 54. The
sixth uses byte 9 to distinguish the five-way ordinal from the
three-field record. The last selects 16 bytes beginning at 37.

At 0x43040b0 only ordinal 3 takes the dword payload at 4. Within
the optional attachment in action 14, the capacity word 2^63 marks
absence. Other examples include a present record whose vector has no
entries. That case must still contribute its address, word and count.

Run `python3 -B research/work-items/RE-009-node115-delayed-order-lists/replay.py`.
The probe compares 48 single and 14 grouped trees. Mixed group
1,16,33 exhausted the default 1 MiB collector arena. There are no
synthetic tree pages in this replay, so the two remaining MiB of the
existing checked heap are available during collection. The original
boundary is restored after each case. No shared provider change is
needed. The Rust tests compare encodings and digests, reject each of
30 truncated buffers, and reject five invalid field selectors. See
`offline.log` for prior and current Linux outcomes.

This covers 85/92 action indices with positive inputs. Full slot and
executable identity remain outstanding.
