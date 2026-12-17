# RE-007 #3916 risk | Updating a promoted position without splitting

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 41190e80a085417b2592232f0f53255cd5078801 located physical
entries but did not mutate them. Independent MIT Rust in
src/node115-position-transition/src/tree.rs now joins lookup with
occupied replacement and nonfull leaf insertion on a rebased image.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/tree-upsert-34f7150/replay.sh`.
[Offline log](offline.log) includes tool versions, hashes, FDEs, raw
instructions, relocation, tests and comparisons. Static decoding and
synthetic probes only. No dependency changes.

## Evidence

ELF VAs with text file offset VA minus 4096. In 0x3cd9410, lookup at
0x3cd9429 returns a descriptor. On tag 1 with nonzero node, 0x3cd9444
scales the slot by 64. From 0x3cd94e6 four vector transfers preserve
the old row in the result before writing the replacement.
On vacancy with nonzero header the call at 0x3cd9494 passes the
five words beginning at caller stack +16 to 0x3708e80. With a leaf,
0x3708ec8 calls 0x34f7150 with the final three words, key and row.
0x34f7176 branches away for length >=11. Otherwise slot+1 <= length
takes two overlapping shifts through GOT 0x64df568 (memmove relocation)
at 0x34f71f7 and 0x34f7224. Length minus slot determines the counts
in units of 8 and 64 respectively. Append skips both. Stores at
0x34f7258..0x34f726b install the row and incremented 16-bit length.
0x34f752d returns the leaf triple. INC at 0x3708f6c wraps the separate
tree count at header +16. Nonzero leaf leads to the caller's marker
dword 2 at 0x3cd9579. Only that dword is defined for absence.

## Comparison and limits

check.py uses the sibling search packet's trace.py to propagate
Capstone-decoded operands across lookup and selected update blocks.
Call boundaries and descriptor transfers are modeled explicitly.
Memmove uses a snapshot of the source slice. The 4096-byte image and
64-byte result (zero-initialized marker buffer) agreed in all 552
cases, 2296320 bytes. These include 264 inserts with 220 shifts and
288 replacements with 24 internal hits. Counts 0..11 cover each legal
slot in scope. Synthetic partial trees isolate visited paths. All-ones
tree totals are arithmetic stress inputs outside valid tree invariants.
Both mutations failed. 26 locked tests passed per profile.

NeedsRoot and NeedsSplit are local stops before allocation. No claim
for small-tree conversion, physical promotion, full leaf splits, whole
caller equivalence, compiled identity, normalization, registration or
gate. The logical ring merge remains separate. Next resolve the split
pivot and side selection from 0x34f7197 through 0x34f72bf.
