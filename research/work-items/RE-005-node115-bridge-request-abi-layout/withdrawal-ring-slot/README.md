# RE-005 #3917 bridge withdrawal ring lookup and occupied update

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 2ce970427738df696bda3bee5cd6e7b455676f83.
MIT wrapper using the existing rustc 1.95.0 alloc library (MIT/Apache-2.0).

## Reproduce

From repository root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-ring-slot/run.sh`.
Only local Rust probes and tests execute. The offline log includes compiler
and linker versions, source and lock hashes, ELF VA bytes and both builds.
Absolute checkout prefix removed. No new Cargo dependency.

## Evidence

Change types: non-ui
Test results: 14 tests per profile, 11287 cases including 5318 hits per optimization level. Two linked builds each matched 455/455 bytes.
Proof of change: src/node115-bridge-request-abi/src/ring.rs supplies the search used by src/slots.rs for the second storage form. tests/slots.rs checks the wrapped update and preservation on rejection.
Runtime logs: [offline.log](offline.log) records the comparisons, controls and cargo results.

At 0x3cddee8 in 0x3cddd50..0x3cde2f9 the non-sentinel branch
passes collection and saved key to 0x45521d0..0x4552397. The helper
returns a logical index in RDX and zero on equality in RAX. Its split
uses capacity, buffer, head and length at offsets 0, 8, 16 and 24.
For wrapped storage it compares physical row zero first. Equal returns
the split index. Smaller stored key selects the low-address segment,
otherwise the high-address segment. Both loops compare 32 bytes at
104-byte strides. The caller checks for miss with length >=64 before
conversion. At 0x3cde032 a hit requires index below length, adds head,
subtracts capacity once if needed and advances 32 within the selected
row. The jump at 0x3cde060 joins the [tree replacement](../withdrawal-tree-slot/README.md)
at 0x3cde18a. The Rust row stores the opaque 72 bytes as nine LE words.

## Comparison and registration recommendation

Upgrade existing node115-foundation-map-search-45521d0 in place under
rust-alloc. Preserve the prior comparison. No extra extent or first-party
credit. The original unlinked SHA-256
1ba7878ccdb52683f38ccff183a9131ab16964ff00d6214404b2e9aa468ed27c
is reproduced in both crate and isolated module. Twenty differing bytes
are five GOTPCREL operands. GNU ld places the module function at its FDE
start and the single memcmp GOT slot at 0x64dfb50 from readelf -rW.
Both dynamic relocations identify memcmp, with version GLIBC_2.2.5 on
target. The linked probe leaves the import unversioned. No runtime binding
claim. Each full FUNC size agrees with the independent source and target
FDEs. [linked.hex](linked.hex) contains the emitted function at offset zero
with SHA-256 298a347767d4088e0c0d971efe198b7c7827a77d2d7754fc1ef4cbf06b931e1b.
No masks or byte patches. A shifted GOT breaks all five displacements.
Start, operand and final byte flips also fail equality.

The independent static split/loop model and Rust compare logical positions,
displaced bytes and all live rows, 29519854 bytes per build. Synthetic
unique sorted keys cover empty and full storage, both sides of wrap,
all head/length pairs for the small capacities listed in replay.py and
selected larger cases through 65. Tag validation is local. No caller
byte identity, full tracker, insertion, conversion, allocation behavior,
signing or milestone claim. Next trace the vacant 104-byte row insertion
at 0x454a6b0 below the conversion threshold.
