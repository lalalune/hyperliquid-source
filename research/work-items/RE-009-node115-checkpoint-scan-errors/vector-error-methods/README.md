# RE-009 #3910 vector checkpoint error dispatch and type IDs

Storage, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision dce4bb5fa5a4874aedbb879fc6047e6eef49dae2.
Static ELF VAs. Reuses the Rust scan, ../diagnostic-construct/Cargo.lock
and licensed anyhow 1.0.86 (MIT OR Apache-2.0).

## Evidence

Change types: non-ui

Proof of change: ../verify_scan.py bound the slots. This replay compares
their complete method bodies and referenced constants. From constructor
0x4303220 and table 0x6484648 the +8 and +16 accessors yield 0x6484278
and 0x64845c0. Each +40 Display pointer shares the drop and formatter
of its enclosing Error table. Boxed Display at 0x3f46e90 calls +8 then
uses inner +32 at 0x44e86d0, which jumps through 0x64df720 to Formatter
pad. Boxed source and cause use inner +48 at 0x42345a0, returning a
null data pointer. Source roles follow Rust symbols and table context.
Tiny bodies alone cannot uniquely establish type identity.

The downcast at 0x4303060 compares against the matching 16-byte String
identity at 0x454c30. The MessageError and ErrorImpl methods instead
reference 0x451f00 and 0x455710. These are the same divergent constants
found on the two inline paths in ../error-trait-tables. Both compiler
variants agree on their own constants. Varying only the binary codegen
units does not resolve either discrepancy. The dependency build identity
remains unknown.

Runtime logs: [offline.log](offline.log) preserves FUNC and FDE bytes,
source references, slot layouts, target data, controls and JSON records.
From repository root with cached packages and Rust 1.95.0 run

    set -o pipefail
    q=research/work-items/RE-009-node115-checkpoint-scan-errors/vector-error-methods
    bash "$q/replay.sh" | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Test results: Two independent builds per release ThinLTO variant.
Default has an 84 versus 90 byte boxed drop and identical source bodies
for the other 15. Two codegen units give seven raw, nine normalized
only and zero unmatched among 16 distinct FDEs. Mask only four-byte
PC32, PLT32 and GOTPCREL fields. All 270 single-position low-bit changes
fail bytes or destination checks. Both 40-byte descriptions match.
No captured execution, linked placement, transitive identity or gate claim.

## Controller handoff

Exclude both wrapper type ID counterexamples, the previously registered
0x4232420 and 0x4234530 and the 0x4230e90 comparison in ../vector-cleanup.
Review these 11 dependency candidates with their slot context.

- Raw 0x42345a0, 0x44e5aa0, 0x42345c0, 0x3f46e90, 0x3f46e80,
  0x3f46bc0, 0x42345d0.
- Normalized 0x44e7ee0, 0x44e86d0, 0x3f46e70, 0x4234520.

Next trace the vector scan's directory-open error, which bypasses
the three String diagnostic constructors.
