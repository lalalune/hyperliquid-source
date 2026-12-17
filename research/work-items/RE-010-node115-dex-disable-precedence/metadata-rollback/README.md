# RE-010 #3920 DEX asset validation and rollback

dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 264ded4b3173b6ed621a29553c26a47817921dba. Independent Rust
src/dex-registry/src/registry/asset.rs SHA-256
baf5f1917b9f6f29fc380ae453db4de6f65f95c95ae14d2e94cfe7f78d3fb928.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log). From repository root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/metadata-rollback/replay.sh`.
Versions, digest, ELF VA disassembly with bytes, relocations and raw
results are in that log. No captured code ran.

Proof of change: Base E0432. The [entry study](../../RE-007-node115-asset-registration-path/README.md)
now has executable metadata behavior. At 0x446bf88 the clearinghouse calls
0x3c42130 before [oracle insertion](../oracle-append/README.md).
Name length precedes count, then byte equality via bcmp at slot 0x64df9f8,
precision byte, optional key lookup, second length and parsing. The two
0x158 arms differ in initialized payload. The parse failure record passes
through unchanged. At 0x3c422f4 an owned 32-byte record moves into the
vector via 0x3d16b20. After the push, multiplication overflow at 0x3c42308
selects all ones at 0x3c42612. The add also saturates. Decode rechecks
the quotient and updated count and uses the indexed record, including
the saturated case where the index can alias an earlier row.

At 0x3c426e4 conversion takes the 16 parsed bytes, mode 2 and 6 minus the
stored byte. Failure and zero reach 0xad at 0x3c4284c. The outer helper
discards that diagnostic or its internal index error and decrements length
at 0x3c425bb before returning 0x152. tests/registration_pair.rs exercises
both new and live pairs followed by zero conversion. Two rows survive in
metadata, oracle and perp storage.

Test results: 10 named integration tests in each profile (the previous
oracle packet counted two additional doctests in the pre-rebase run).
197376 static trials with repeated boundary combinations, eight output tags
and zero mismatches. The driver checks helper order, mode, scale, parse
payload, record retention and output words. Precision before duplicate
changes 128 outcomes, accepting zero changes 34663 and retaining failed
pushes changes 121229. Synthetic prior records use precision 3. Imported
records are assumed valid. The unrelated upstream adversarial.rs E0308
remains excluded. No machine comparison, normalization or gate claimed.

Key lookup representation, 0x447d760, 0x43099f0 parsing and 0x421e9d0
conversion remain external. Next compare the full 0x3d16b20 push FDE,
including allocation and unwind relocations.
