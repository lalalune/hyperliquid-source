# RE-009 #3910 storage | Recursive snapshot field drop glue

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d3df566a98be7fae0cb7b546835d1b1c95698863.

## Reproduce

From repository root with Python 3.12, Capstone 5.0.7, GNU binutils 2.42
and rustc 1.95.0 on Linux x86-64

    python3 research/work-items/RE-009-node115-explicit-snapshot-singleton/recursive-drop/verify.py

Independent MIT object-only probe.rs uses std and rustc --edition=2021
--crate-type=lib -O --emit=obj. No Cargo graph, linking or execution.
Foreign allocator declarations are placeholders for object generation only.

## Evidence

Change types: non-ui
Proof of change: payload-arrays stopped at the recursive call. All ten
normal payload call sites, four retained worker sites and two recursive
edges resolve to the same 297-byte FDE [0x230af10,0x230b039). ELF VAs
and raw bytes in instructions.txt. The candidate 168-byte record has
two 24-byte blocks, a recursive vector, another block and 72 opaque
bytes. Ownership shape inferred from code generation. No field names
or contents identified.
Test results: offline-log.txt records the repeat object hash, default
allocator mismatch (300 bytes) and 297 rejected one-bit mutations.
Runtime logs: offline-log.txt from static comparison only.

## Registration candidate and limits

results.json and compiler-only record.hex give placement for storage
Rust drop glue. Raw equality 261/297. Only nine four-byte object
relocations differ. Each signed displacement resolves to the declared
slot or PLT entry, giving 297/297 with relocation checks. The two
self calls already match raw. Dynamic records bind release and cleanup
panic slots to 0x635de30 and 0x1680cab and the PLT to _Unwind_Resume.
Allocator and panic identities are inferred. Their bodies, exception
tables and full linkage remain open. No gate requested. Next reconstruct
the normal recursive release sequence for both selector call paths.
