# RE-009 · #11359 · Inline lists in delayed actions 17 and 75

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Action 17 names the same 0x44f51a0 visitor as the first field of
VTG P index 0x27. Its return is the whole action branch. Wrapping the
field in another list would add a spurious index. The interpreter
replays the 35 three-way inputs through the action descriptor and
checks the inner tag stream at 10 and the outer one at 92.

Action 75 builds eleven lists inline at 0x4426b20. Only five are
buffers. The first two children are 32 bytes at 128 and one byte at
181. The other list entries interleave the buffers, a two-way ordinal
at 180, a dword at 176 and two words at 160 and 168. A visitor with a
32-byte resident field at 96 takes only its first 24 bytes as a buffer
header. The test varies the unused bytes.

Run `python3 -B research/work-items/RE-009-node115-delayed-inline-lists/replay.py`.
The 47 comparisons include both actions in one mixed case and all 32
combinations from the middle branch of action 17. The probe uses the
same bounded synthetic heap arrangement as the preceding indirect
action replay. The compact reader checks the entire encoded tree and
digest, rejects two invalid tags and drops the slot on each of 64
missing allocations. See `offline.log` for before and after runs.

These two indices increase action coverage from 86 to 88 of 92.
The other four have distinct inner dispatch tables.
