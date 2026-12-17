# RE-010 #3914 — Single byte ranges in tracker equality

Linux x86-64 #115 l1-shared, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 54c4f519809f9e7a1abfc5ca6f993586f4aeef36. Previously the
inline_fields model returned None for these pointer-backed tags.
The new src/node115-slice20-equal/byte_slices.rs handles them separately.

## Reproduce

From repository root run
`bash research/work-items/RE-001-node115-slice20-equal/byte-slices/check.sh`.
Uses the crate lockfile and sibling inline-fields table decoder and frozen
target.txt. Only independent Rust and offline tooling execute.

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) records readelf FDE and dynamic
binding, original ELF VA bytes (code offset VA minus 4096), table-derived
tags and full optimized probe disassembly. For equal raw tags, inner slot
7 and nine outer slots lead to [0x5379127,0x5379152). The qword lengths
at R13+24 and RSP+32 must agree. System V RDI and RSI then receive the
pointers at R13+16 and RSP+24. RDX retains the byte count. RIP after
0x537913f plus the signed displacement yields 0x64df9f8, bound by RELA
at file offset 0x163a10 to dynamic symbol 11, bcmp@GLIBC_2.2.5.
Nonzero EAX or unequal lengths select 0x5379d60. Zero continues at
0x53786c0. This local equality does not imply a tracker hit.

Test results: offline.log shows 11,960 synthetic checks on the ten decoded
tags using the observed length guard and standard bcmp semantics. Each
length includes every one-byte high-bit mutation and prefix mismatches
in both orders. Also checked 126 unsupported inputs, debug and release
tests and Clippy. Six in-memory changes detect table, relocation, length,
call or branch corruption by invariant checks or changed decoded output.

Runtime logs: offline.log includes versions, source hash and two identical
object hashes. Compiling the module alone initially emitted no standalone
body. The exported probe retains the Rust implementation. Its call at
+0x3b has R_X86_64_GOTPCREL bcmp - 4 and tests EAX, matching the target
import and zero predicate. The wrapper ABI, dispatch and return differ.
No masks, resolved runtime address, libc body, full compiled window,
registration or gate claimed. Assumes valid slices. Next trace the second
range jumping into 0x537913f from 0x53799a6.
