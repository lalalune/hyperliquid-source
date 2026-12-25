# RE-005 #3912 · Can a trailingStop key return an error?

Action-wire on Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b6d630bff3bc13168b74130e24bb48e812ec860c. Static ELF VAs only.

## Evidence

The parent packet left the opener and key writer as unequal-extent
builds. The current catalogue has independent comparisons for both.
Associate existing 0x471ba50 with 0x46d41b8 and 0x4713ba0 with
0x471bb9e and the six field calls listed at the end of offline.log.
The log binds all three complete FDEs and hashes, prints both helpers
and selected parent instructions, and decodes the six slices in order.

Observed at 0x46d41ad and 0x46d41b2, 23 and 6 exclude the opener's
30-byte special case and count overflow. The word store at 0x471bad9
creates bytes 00 01, copied onto the stack. The first key therefore
writes LF. At 0x4713bcc the key writer saves the compound pointer,
recovers it at 0x4713ca1 and writes 2 at offset one. The other stores
target its own frame, writer length or output buffer. The opener returns
00 02 via the 16-byte copy at 0x471bc37. The parent copies byte zero
to [rsp] at 0x46d41e5. Its other local stores start at offset one or
higher. Subsequent keys write comma LF and leave 00 02 in place.
All six checks read [rsp], never a register result.

## Comparison and limits

Inference for valid, disjoint serializer, payload, stack and Vec storage
under the SysV ABI, with ordinary helper contracts. The branch selections
in replay.py encode the above manual dataflow and the non-error px result
from ../px-return. Both successors remain for other conditional branches.
The traversal requires the milestones in order on every returning path.
It excludes the tag-2 propagation, tag-1 constructor, six panic edges and
px error propagation. All normal returns pass 0x46d481f then clear eax.
Depth overflow and failures inside helpers can still prevent return.
The + and - markers denote graph membership for the selected inputs
(first key in the key dump), not dynamic coverage. No alias proof for
invalid storage, execution, new byte credit, normalization or gate.
Parent compiler identity, nested helpers and whole ELF remain open.
Next compare the borrowed Option build across the activation branch.

## Reproduce

From repository root with Python 3.12.3 and Capstone 5.0.7, run
`d=research/work-items/RE-005-i3912-pretty-trailing-stop/key-state`
then `python3 -B "$d/replay.py" | diff -u "$d/offline.log" -`.
Seven in-memory controls change the length, initialization, state store
offset and value, final key displacement, panic condition and return clear.
All were rejected. make doctor passed. Base make verify failed at
verify_packets with a digest mismatch in src/node115-agent-erase-state/nonce.rs.
