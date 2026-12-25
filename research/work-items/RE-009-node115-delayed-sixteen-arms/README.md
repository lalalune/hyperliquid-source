# RE-009 · #11359 · Delayed action 27

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The outer collector selects action 27 at word 161 and advances eight
bytes. Visitor 0x3b69fd0 supplies 34 payload positions and child 34 for
the logical tags. A low first word belongs to the first buffer of arm
8. The remaining choices use a high-bit tag. Rust rejects the reserved
high-bit spelling of 8 and indices past 15.

The `records` rows in `oracle.json` give the child position, input
offset (or logical tag for the last child), descriptor, visitor and
initializer. The `nested` entries give the inner list layouts. Arm 2
uses independent vectors with strides 48 and 32 and an optional vector
of 21-byte records. Arm 4 contributes a pair of words and one length
of two per visit. Arm 8 projects the trailing word before the list of
four variable fields. The projected payloads are grouped by arm but
the tag sequence preserves input order.

Run `python3 -B research/work-items/RE-009-node115-delayed-sixteen-arms/replay.py`.
The #115 instructions are interpreted as data with synthetic inputs.
The fixture borrows the unused end of the synthetic heap for collector
nodes and restores the boundary after each case. The 64 singleton
cases, 16 reversed batches and three mixed batches exercise every
payload position. The compact Rust test compares the complete encoded
tree and digest, shortens each of 49 separate allocations and tries
three invalid tags. See `offline.log` for the Linux results.

This adds one outer action for 89 of 92. The input images are
synthetic. Live checkpoint behavior and binary identity remain open.
