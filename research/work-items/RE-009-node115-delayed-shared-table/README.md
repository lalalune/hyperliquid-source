# RE-009 · #11359 · Shared vote visitors in delayed actions 21 and 90

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

At outer word 155 the target calls 0x459d000 directly. The seven
choices include the nested vote at child 9, with the original leading
word and a 176-byte record. At word 224, visitor 0x45028a0 first
takes a buffer and then passes the next 176 bytes to 0x43d10f0.
Both paths enter that same thirteen-way visitor. The Rust reader
uses the existing outer vote projection for action 21 and a list
of a buffer and an inner vote for 90. Delayed records can repeat
so their values are appended in order without imposing uniqueness
across input records. Map and set entries retain their own checks.

Run `python3 -B research/work-items/RE-009-node115-delayed-shared-table/replay.py`.
The interpreter reads the verified ELF as data. The probes capture
all 15 outer and 18 inner payload indices with their descriptors,
both tag sequences, and the nested list calls. The two maps use
0x37c50e0 and 0x37c3fe0. Ring and tree visits are checked by address
for 480 rings and eight trees. Ten pairs of compact records with a
wrapping ring or a tree yield equal results. These include nested
maps in 152-byte and 56-byte vectors. The final cases combine keys
across action families.

The compact reader compares the complete encoded result and digest
for 164 inputs and batches. It rejects 670 shortened allocations
and five malformed selectors. See `offline.log` for the Linux runs.
The two newly supported indices bring slot 41 to 91 of 92 on bounded
fixtures. Action 68, native input coverage and binary identity remain open.
