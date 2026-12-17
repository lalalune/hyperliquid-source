# RE-004 #3908 — which spot value receives the paired increments?

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 536c682db4e0302ca61a4ac26ace10508557472b. Independent MIT Rust
in src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

Run from repository root on Linux x86-64 with Rust 1.95.0, GNU binutils
and Python Capstone as recorded in offline.log.

`bash research/work-items/RE-004-node115-spot-amount-batch-handoff/quantity-ring/replay.sh`

The script builds two optimized objects and separate opt 0/3 harnesses
using the default linker. It reads the ELF statically. No node execution.

## Evidence

Change types: non-ui
Proof of change: before.log requires a preselected value. The new Rust
lookup returns the logical hit or insertion index and the update adapter
selects the destination on a hit.
Runtime logs: offline.log
Test results: 6144/6144 per optimization level and four Cargo tests.

Original ELF VAs, text file offset VA minus 4096. Full FDE
[0x24cd630,0x24cd74b) decoded. The direct call at 0x2d3027f in
[0x2d301b0,0x2d3082e) passes the key saved at rsp+88 and a descriptor
with capacity, pointer, head and length. See ../quantity-accumulation/offline.log
for the caller bytes. AL bit zero set exits. Otherwise the caller
bounds checks RDX, adds head, subtracts capacity once if needed and
uses stride 112 plus eight. This leads to the 104-byte value used by
the tag 418 update. The split case compares the first key at physical
slot zero first. Equality there returns the first segment length.
This affects duplicate keys even though their production is unknown.

## Implementation and comparison

Both optimized object extractions produce the same 285 bytes. Target
length 283, 56 unequal offsets within the common extent. The first
difference is at +66. Short versus near branches, alignment and shared
versus duplicated returns prevent raw identity. No instruction patching.
compare.py follows taken and fallthrough edges in order, traverses NOPs
and direct jumps, compares conditional mnemonics with destinations
resolved by traversal, and requires byte identity on all other operations.
All 89 target and 90 compiled instructions reached in 88 paired states.
No calls, RIP data, vtables or object text relocations in the leaf.
Mutating the stride and redirecting a branch each fail comparison.

Seed 3908 covers empty, sorted, duplicated and high-bit keys with 2037
split layouts. The decoded integer flow from the sibling packet supplies
the oracle for the full search, caller selection and singleton update.
All logical keys and 104-byte values plus index and hit status compared.
2543 hits. Ignoring head selects a different address on 2016 hits.
The separate accumulation replay also passed 4096/4096 per build.

## Results and limitations

Valid ring geometry and tag 418 assumed. Type names and container source
are inferred. No raw byte registration or full gate requested. Tree
storage, other event tags, downstream calls and whole ELF remain open.
Next resolve the tree search at 0x2d30205 and compare both storage
variants on identical ordered keys.
