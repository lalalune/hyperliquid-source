# RE-005 #3907 · Which parent row survives duplicate addresses?

Serialization fork, Linux x86-64 #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6e6fe3ade8129bc2164ac2102bf5189486d6db81. Independent Rust in
src/node115-bincode-container-codec/src/lib.rs and tests/parent_order.rs.

## Reproduce

From repository root with the Linux tools in offline.txt run

    n=research/work-items/RE-005-node115-part-serialization-29-proof/parent-row-order
    bash "$n/run.sh"
    (cd "$n" && sha256sum -c MANIFEST.sha256)

Two independent object reports must agree. Only static ELF reading and
offline Rust tests run. Checkout paths shortened in the recorded log.

## Evidence

Change types: non-ui
Proof of change: The base returns all rows in input order. The new
decode_ordered_parent_rows continues from that boundary through the
call at 0x2e3c4b0. Stable ascending order plus whole-row swaps preserve
the last occurrence of each address, including its original payload.
Runtime logs: offline.txt gives linked ELF VA bounds from FDEs, parent
and drift excerpts, complete short sort, sort entry and compactor,
resolved slots, raw object and offset differences.

The parent skips sorting below two and branches at 21. Short insertion
at 0x26c76a5 compares the current row against the previous at stride
96 using memcmp of 20 bytes, skipping movement on nonnegative results.
The long path through slot 0x64e88d8 reaches 0x4f39140, identified as
stable driftsort by node115-w20-sysroot-mono-4f39140. It calls 0x4fab020
where 0x4fab1e6 selects the same 20 bytes via slot 0x64dfb50. Stability
on the large path relies on that library attribution. At 0x2318540
and 0x2318662 the two equality scans combine 16 and 4 bytes. Equal
keys exchange six 16-byte chunks. After the first duplicate, distinct
keys copy into the free position and advance the output count. Equal
keys replace the preceding retained row without advancing that count.

## Results and limitations

Test results: 26/26 per locked profile. Tests vary every key position,
distinguish adjacent compaction from sorting, and check twelve counts
including 20/21, 64/65 and 128 against last insertion by key. Decoder
charge and unread suffix remain intact. No target execution.
The 499-byte compactor has no object relocations and matches 263 raw
bytes. No byte masks. Both graphs have 109 reachable instructions.
Replay traverses branches in flag order, resolves jump destinations,
allows swapped JE/JNE successors and excludes unreachable NOPs only.
Other instruction bytes must agree. Three bit changes at 0x24, 0x4e
and 0xe4 are rejected. No raw equality claim or new registration for
node115-xcopy-2318520. The sort transitive closure, parent ABI, unwind
and whole ELF remain open. No gate requested. Next trace the choice
at 0x2e3c4c4 between the small and large representations.
