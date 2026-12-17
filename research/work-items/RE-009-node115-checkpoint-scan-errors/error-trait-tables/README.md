# RE-009 #3910 checkpoint diagnostic Error and Display tables

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 41cffe66c5f4f961f9d4c6a67fe1b208cebc6565. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: ../diagnostic-construct left four accessor destinations
unchecked. Following constructor fields at +8, then dispatch slots +8 and
+16 and the returned table addresses yields these pairs.

| Constructor | MessageError (24 bytes) | ErrorImpl (80 bytes) |
| --- | --- | --- |
| 0x2a020b0 | 0x6444548 | 0x6444980 |
| 0x4ece2a0 | 0x649ddd8 | 0x649e378 |

Each 88-byte table has alignment field 8. Its +40 slot points 32 bytes
back to a Display table sharing drop and Display. Each boxed drop also
equals the corresponding constructor cleanup. Boxed Display calls through
+8 of the outer dispatch table, then jumps through +32 of the returned
table. Both boxed source and cause instead jump through +48, which returns
a null data pointer on the inner message. The source compiler folds the
two inner null-returning methods together. The target keeps distinct VAs.
No unique attribution from a short function alone is implied.

Runtime logs: [offline.log](offline.log) contains source and target bytes,
table data, symbols, resolved slots, mutations and JSON metrics. Reuses
../diagnostic-construct/Cargo.lock, the parent Rust probe and anyhow
1.0.86 (MIT OR Apache-2.0). No probe or captured execution.

Test results: PASS with retained counterexamples. Two independent release
ThinLTO builds agree. Run from root with cached packages and Rust 1.95.0

    set -o pipefail
    q=research/work-items/RE-009-node115-checkpoint-scan-errors/error-trait-tables
    bash "$q/replay.sh" | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

32 distinct complete FDEs against compiler FUNCs, 14 raw matches, 16
normalized only and two unequal boxed drop extents under these flags.
See ../delegated-cleanup for the alternate build matching one of those.
Only four-byte PC32 and GOTPCREL fields masked on equal extents.
30 opcode corruptions rejected, plus 16 redirects caught after masking.
Eight GOT references resolve to four checked slot and callee pairs.
All four 40-byte descriptions agree. Both paths share the same target
type IDs by role at 0x451f00 and 0x455710. All four type_id bodies match
outside PC32 but both 16-byte constants differ from this build. The
String downcast result in ../diagnostic-construct does not extend to
these wrapper identities. Cause of drift unresolved.

## Controller handoff

At the working revision five matches already have registry entries.
Exclude the four type ID mismatches. Review these 21 dependency candidates
with the dispatch context above, including tiny shared method bodies.

- Raw 0x29f5da0, 0x2cac650, 0x29f5dd0, 0x2a027d0, 0x2a027c0,
  0x29f5d70, 0x29f5dc0, 0x4e62470, 0x57e5d60, 0x4e624b0,
  0x4ececc0, 0x4ececb0, 0x4e62460, 0x4e624c0.
- Normalized 0x2cd68d0, 0x2cd6910, 0x2a027b0, 0x581f810,
  0x581fe80, 0x4ece870, 0x4e62420.

No full gate or transitive helper equivalence claimed. Next compare
wrapper type IDs across existing licensed anyhow build variants.
