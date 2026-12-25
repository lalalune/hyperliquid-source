# RE-010 #3914 · Which table probe does nonce admission call?

Component l1-shared. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c.

## Observation

The [map dossier](../README.md) connects five callers to slot 0x64e7ee8.
Its RELATIVE value identifies Tracker::lookup at 0x3be7e80..0x3be7fb9.
The direct call at 0x3be7eee selects 0x3ee6e80..0x3ee6fac. Both ranges
are linked VAs with exclusive ends from .eh_frame. On the compiled side
we follow the PLT32 operand at +111 of the lookup symbol. This distinguishes
the particular find instance even when two compiled instances have the same
body. The [entry comparison](../../RE-001-node115-l1shared-low-nonce-entry/README.md)
checked its first 226 bytes. The probe takes the table at tracker +0xf0,
uses a 64-byte row stride and compares the key at +40 and +56 (16+4 bytes).
A null result branches to empty deque creation in the caller.

## Implementation and comparison

Same independent Rust nonce_lookup source and lock as RE-001-node115-l1shared-low-nonce-lookup.
The previous mapping dropped the hashbrown version. before.log shows
three filename mismatches even with matching coordinates. Retaining
hashbrown-0.15.2 in rustc's directory mapping while keeping indexmap
unversioned matches all four Location records including the complete
filenames after resolving their pointers. No binary edits.

offline.log retains both raw bodies, caller instructions and all eight
four-byte signed displacements by offset, ELF kind, addend and resolved
addresses. 271/300 bytes agree raw. 268/268 outside .rela.text fields agree.
PC32 offsets 226,261,274,290 name Locations. GOTPCREL offsets 232,267,296
resolve to the 25-byte overflow helper, 283 to the 61-byte bounds helper.
The checks bind both sets of destinations and reject a low-bit flip at
each byte on either side, including all masked positions.

## Reproduce from repository root

Linux x86-64, Python 3.12.3, rustc 1.95.0 (59807616e), Cargo 1.95.0,
GNU ld 2.42. Offline release, thin LTO, overflow checks, four codegen
units and --emit-relocs via entry.lookup.CARGO. Only static ELF reads
and compilation. The work directory holds temporary Cargo trees.

```sh
p=research/work-items/RE-010-node115-nonce-map-identity/lookup-find
python3 -B "$p/baseline.py" | diff -u "$p/before.log" -
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
```

## Limits

RE-002-node115-indexmap-wave4-link already covers this range as a dependency.
Record the caller association only. No new window or gate. The call targets
here are checked for destination and extent. Next compare the panic helper
instructions and their referenced messages. Hash and insert remain separate
open comparisons. No runtime, component or whole-ELF equivalence claim.
