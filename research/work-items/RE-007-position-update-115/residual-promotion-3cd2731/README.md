# RE-007 #3916 risk | Residual positions across promotion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 21e8c611e7aa028dac3e09700acd22ccb6316832 returned the pending row
on promotion and left residual insertion to the caller. Independent MIT
Rust in src/node115-position-transition/src/ring_merge.rs joins both
passes for valid sorted unique ring inputs and returns the storage
variant and updated count. Tree contents use std::collections::BTreeMap.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/residual-promotion-3cd2731/replay.sh`.
[Offline log](offline.log) retains raw disassembly, FDEs, input hashes,
toolchain, locked tests, differential results and first counterexamples.
No new dependencies. Only synthetic Rust and static analysis run.

## Evidence

ELF VAs, text file offset VA minus 4096. Inside [0x4205f50,0x42065c8)
the second iterator stages ring fields at 0x42062fa and advances the
head and length before checking the tag at 0x42063e9. The row argument
at RSP+0xa0 receives the tag, split header, signed size from slot+24,
two 16-byte blocks and the last word. Call 0x42064cc to 0x3cd9410
ignores the returned old row. TEST R12 at 0x42064d1 skips zero size.
INC and CMOVE select all ones on wrap at destination offset 32.

Lookup 0x3cd25c0 calls 0x455cb20. JE at 0x3cd2726 bypasses promotion
on a hit. JBE at 0x3cd2731 bypasses it on misses through length 63.
0x3cd276f calls 0x388e7c0 with the saved ring. The latter calls
0x3dcb850, allocates 0x328 bytes, initializes a zero count at +0x322
and calls 0x3577680 with a 72-byte-stride range. The result triple is
installed alongside the high-bit sentinel at 0x3cd2856. Lookup resumes
at 0x3cd286e with unsigned comparison at 0x3cd28a5. The vacant tree
arm calls 0x3708e80 at 0x3cd9494. Preserving all distinct rows in
unsigned order is the inferred contract of these tree helpers.

## Comparison and limits

check.py propagates register and memory values over Capstone-decoded
ring iteration, payload staging and count instructions. At the keyed
call it applies the decoded vacancy threshold and assumes successful
ordered insertion. This checks dispatch and row transport independently
of physical tree layout. See sibling ring-insert-4546900 for ring shifts.
The probe uses disjoint keys, seven destination lengths, six source
lengths, six head offsets and four initial counts. All 1008 cases agreed
on count, storage kind and 3405888 live bytes including 360 promoted
cases. Two mutations failed. 24 tests per profile include a shared
close followed by zero and negative residuals across promotion.

No claim about corrupt rows, allocation failures, tree shape, internal
sorting, diagnostics that diverge, two-build or compiled identity.
No masks, new registration or gate requested. Next resolve physical
tree descent through +0x328 and leaf vacancy at 0x3cd2958.
