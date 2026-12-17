# RE-008 · The timed vote map at 0x51ffde0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 224d1a302 includes the [previous tree comparison](../RE-008-node115-consensus-tree-writers/README.md).
Addresses below precede the PIE load bias.

## Evidence

Change types: non-ui

Test results: [Offline transcript](validation.txt). The four earlier tests and
the [new empty-tree case](empty.rs) pass. The latter removes 256 keys, writes
the empty map to a nonempty buffer, then reinserts one signer and replaces
its round at 250, 251 and u64::MAX. Every emitted byte and count is checked.

Proof of change: [Rust implementation](timed_map.rs), [raw object section](bodies.bin)
and [records](records.json) include a second, unsuccessful comparison of
the same length. The earlier 816-byte candidate remains in
[associated.json](../RE-008-node115-consensus-tree-writers/associated.json).

Runtime logs: [validation.txt](validation.txt). Run
`python3 -B research/work-items/RE-008-node115-consensus-timed-map/replay_map.py`.
The replay only executes the independent Rust tests, with the test
configuration enabled. The captured binary is read statically.

## Findings

The call at 0x4de66b2 reaches a 940-byte FDE. At +0x2c the writer emits
the length. A null root or zero length at +0x41 through +0x53 skips the
walk. At +0x231 the key goes to 0x58221e0, then the round at +0x257 goes
to 0x5822910, the same helper used for the length. The stack copy places
two arrays at +0x40 and +0x60 and a reference to the recovery byte at
+0x80. The call at +0x2af sends this view to 0x59681d0. The tree ascent
panic uses 0x64a3718 (navigate.rs 534:47) and slot 0x64df830. The replay
checks the path bytes, coordinates, both pointer relocations and all four
registered call destinations. There are no vtable operands here.

920 of 940 bytes match before placement. Six PC-relative fields of width
four, all with addend −4, start at +0x2d, +0x232, +0x258, +0x2b0, +0x39e
and +0x3a4. Resolving only those RELAs reproduces all 940 bytes. Changed
instructions, displacements and data pointers fail the full checks.
Turning early tail duplication back on yields another 940-byte function
with 196 differences outside its relocation fields. The control includes
its own unlinked bytes and relocation list.

The iterator check, tuple encoding, layout seed 7 with checked offsets,
two ThinLTO units and disabled early tail duplication are reconstruction
choices. They do not identify the original source or build. The local
compact, key and signature callees are 637, 118 and 354 bytes. The
callee evidence is checked separately from this caller. This match
advances the direct signing inventory to 286 of 300 bodies, 111,238 of
121,063 bytes. The 14 remaining addresses are in records.json. The
consensus identity gate remains open.
