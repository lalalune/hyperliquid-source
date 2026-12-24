# RE-010 #3914 — Tag 95 ordering call destinations and error records

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 860380e9a35051d1ec0149bb0a2dc955e83bbf39. MIT.

## Evidence

Change types: non-ui

Proof of change: tag95-order-records left nine references in the
unified Rust order symbol unresolved. From the root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-order-edges/check.sh`.
Runtime logs: offline.log includes tool versions, hashes, FDE,
caller, both bodies and every placement. Static target inspection
only. Execute synthetic Rust fixtures only.

The call at ELF VA 0x4e02e2d enters [0x4e5c5a0,0x4e5cc94).
Text file offsets subtract 4096. Match every RIP operand in order.
The compiler GOTPCREL at +0x502 names memcmp. The target call at
0x4e5cad0 reads slot 0x64dfb50 (memcmp@GLIBC_2.2.5), length 20.
All four unwrap_failed calls use 0x64df830 resolving to 0x1680c10,
identified in sibling tag95-native-edges. Each preceding PC32
references one of two exact 24-byte location records (file offset
VA minus 8192). Both absolute pointer relocations correspond to
RELATIVE addends 0x43a956, with all 95 path bytes equal (VA=file).
The third call uses line 161 column 36, the others 534 column 47.

## Implementation and comparison

Test results: duplicate optimized Rust objects agree. One extent
mismatch (1699 vs 1780), no masks. Place the object hypothetically
at 0x4e5c5f1 to align ends, using destination minus field VA minus
four. Last 64 bytes from 0x4e5cc54 match 32 raw and 64 placed.
Six incoming branch conditions and destinations agree in order.
Nine single-bit displacement changes and six location mutations
distinguished. Both decoded bodies agree on 1533 ordinary decisions
and 2387 stress outcomes including 149 error sites. Compiler coverage
390/405 instructions. This extends the sibling static evaluator,
including its sign-only memcmp model and first-error stop.

No libc implementation, panic execution, complete body identity,
registration or gate claimed. Next check unwind call-site ranges
against the five calls and their compiler counterparts.
