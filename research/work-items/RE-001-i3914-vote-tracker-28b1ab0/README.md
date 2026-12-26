# RE-001 #3914 · Two-address vote tracker at 0x28b1ab0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `l1-shared`. Static comparison only. **Partial**. No new window
or gate credit. The question is which of the two-signer tracker's calls
can be reproduced with the generic tracker used by the digest-vote pair.

## Observations

The complete FDE covers 0x28b1ab0..0x28b2f10. The two presence bytes at
R8 and R8+21 precede 20-byte values. The two branches at +0xe4f and
+0xe96 both call 0x2dc4720, passing the same value argument and map
pointers 32 bytes apart. The quorum calls surround these inserts and
both go to 0x28aa050. In the decided-item comparison the first 32
bytes are compared at +0x150 before two words at +0xf2e.
The [consensus trace](../RE-008-node115-vote-signature-tracker/) supplies
behavioral evidence for the round and item interpretation.

## Rebuild and controls

[build.py](build.py) reuses the independent Rust tracker and the
[height-first traversal](../RE-001-i3914-digest-vote-pair-115/build.py).
[vote.rs](vote.rs) instantiates it with two address keys, opaque
72-byte values and a 48-byte item. [stake.rs](stake.rs) supplies a
membership lookup and a stand-in quorum predicate. Neither the
predicate nor the linked program is a working consensus implementation.
No target or rebuilt executable is run.

Rust 1.95.0, opt-level 3, overflow checks, ThinLTO, v0 names and saved
objects. The ordinary build emits 6,974 bytes. Keeping only the two
BTreeMap iterator specializations out of line emits 5,251 bytes in two
clean builds. Those flags are a probe choice. [objects.json](objects.json)
stores the baseline, probe, 18 helper bodies and two iterator names.
Each body is hex followed by compiler relocation offsets, kinds, addends
and names. Only section-name prefixes and terminal LLVM codegen suffixes
are stripped. Repeated definitions must agree on both bytes and fields.

[records.json](records.json) pairs calls in instruction order, with
columns for target instruction, unlinked probe offset and destination
or slot. All 39 calls agree on direct versus indirect form, with a
one-to-one mapping between symbols and 25 addresses. The six GOT
slots are checked against dynamic relocations. The 18 other non-PLT
functions are compared against their respective FDEs. Eleven match
outside four-byte compiler fields, including all four binary searches
and both entry helpers. These are existing registrations. The two
tree iterators, two default insertions, map insertion, quorum and
history collector still differ. A consistent pairing alone cannot
prove a callee's identity.

The probe has 1,061 instructions versus 1,062 in 5,216 target bytes.
Its frame is 0x3d8 versus 0x3c8. At +0xd95 the node reloads the
48-byte item via the incoming pointer. The probe reloads it from a
stack copy. The count loop also duplicates an addition in the probe.
The four PC32 data operands, independent placement and unwind
comparison remain open.

Run `python3 -B research/work-items/RE-001-i3914-vote-tracker-28b1ab0/verify.py --rebuild`.
Omit the flag to replay the saved objects. [offline.log](offline.log)
records the rebuild. The regression tests reject an aliased call,
wrong import, shifted relocation and changed final search byte.
