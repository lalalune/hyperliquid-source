# RE-005 #3917 bridge withdrawal tree slot

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent MIT Rust based on 44b9bae49944d0582cc48c7450a15e2e2a6ed8e7.

## Reproduce

From repository root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-tree-slot/run.sh`.
The log records Cargo.lock, source hashes, tools, full FDE hashes and selected
ELF VA instructions. Only synthetic inputs and locally built Rust execute.

## Evidence

Change types: non-ui
Test results: 13 tests per profile, 496 cases including 66 replacements per opt level, four rejected instruction corruptions.
Proof of change: src/node115-bridge-request-abi/src/slots.rs adds a bounded native node operation to the earlier tagged handoff. tests/slots.rs covers the last byte and snapshot guards.
Runtime logs: [offline.log](offline.log) records the static comparison and offline builds.

The [earlier logical tracker](../../RE-010-node115-withdrawal-signatures/README.md)
describes selection and meaningful signature fields. At 0x368b41f a zero
first qword at R12 selects 0x368b537 directly. Otherwise 0x368b435
precedes 0x368b478 and only a zero BL permits the second predicate.
Both calls take the same staged 32 bytes and saved auxiliary pointer.
See [handoff](../withdrawal-tagged-handoff/README.md) for origins.
The selected path assumes stable arguments and arrival at this block.

At 0x3cddd50..0x3cde2f9, the sentinel first word with count at least
32 permits direct tree access (0x3cddeda). For a non-null node,
+0x482 supplies the u16 key count. A memcmp via relocation 0x64dfb50
compares query against successive 32-byte keys. Greater advances,
less selects the edge, equality enters 0x3cde187. R15 starts at
-288 and loses 72 per comparison including equality. The first value
thus starts at 360, leaving eight bytes after eleven keys. The eleventh
ends at 0x480. The old 72 bytes go to return +8, replacement consumes
all 72 bytes including the opaque tail, and the return word becomes one.
This is a storage copy. It establishes no semantic meaning for padding.

## Comparison and limits

The probe compares complete node images plus a logical result and displaced
bytes. The oracle obtains strides, bias, width and count offset from
Capstone, checks byte origins for both copies and models the branch order.
An initial 352-byte base passed a matching unit assumption but failed the
static comparison. Corrected to 360, both builds agree on 579120 bytes.
Counts 0..11, gaps, every hit position and byte-wise high bits are covered.
The snapshot length, tag and count guards are local safety checks.
Assumes sorted initialized input. No child dereference, insertion, allocation,
conversion, signing, binary matching, masks, registration or gate.
Next check circular storage lookup and its shared occupied path.
