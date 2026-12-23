# RE-009 · #11359 · Indirect action at slot 41 child 52

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Visitor 0x3d28020 takes the 32 bytes at 72, a vector of stored
72-byte signatures at zero and the 48-byte record at 24. Inside
the last record 0x3d297a0 takes the two addresses before its first
word. The descriptor at 0x6479308 reaches 0x3b84b80. This reads
the pointed-to 240-byte action through the same 0x3714e60 visitor.
It does not copy the address of the allocation into a leaf.

Run `python3 -B research/work-items/RE-009-node115-delayed-boxed-action/replay.py`.
The offline interpreter checks twelve single inputs and three mixed
groups with one to four indirections terminating at a unit case, a
shared P case or a word. As with the shared record-list replay, no
synthetic tree pages are used. The collector may use the spare heap
pages until the end of the case. The original bound is then restored.

The Rust tests compare complete trees and digests and shorten each
of 50 allocations by one byte. The reader rejects a missing, repeated
or cyclic pointer. It locally bounds recursive decoding and encoding
at 32 indirections. A Rust-only test accepts 32 levels and rejects 33.
No native depth limit is inferred from that control. See `offline.log`
for the before and after results.

This brings tested action indices to 86/92. The native state root and
unrestricted nested inputs remain outside the demonstrated scope.
