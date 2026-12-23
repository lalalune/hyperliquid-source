RE-001 (issue 3925): vault deposit share update 0x44ad9e0, third narrowing (partial, narrows)
==============================================================================================

- Component vaults. Target Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses.
- Status: partial, narrows. No window is registered and no byte credit is claimed. The function is not byte-identical.
- Builds on RE-001-i3925-p01-deposit-shares-narrow2 (same lane). narrow3.py imports that packet's script for the
  target facts and the disassembly helpers. harness/ is a copy of the narrow2 harness with two changes (below).
- Toolchain: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO (lto = "thin"), no RUSTFLAGS.
- Evidence: offline.log holds every number below. narrow3.py prints the target facts; with --rebuild it builds
  harness/ four times, each in a fresh temporary target directory, and compares the linked body with the target.

Changes against the narrow2 harness
-----------------------------------

1. harness/bin/src/vault/l1_map.rs: the L1Map iterator's next() has no #[inline] hint (narrow2 copied the hint from
   src/node115-base/src/l1_map.rs). The rmp sequence-writer packet RE-002-i3929-l1map-rmp-sequences also needed
   this iterator without hints to match 83 #115 collect_seq bodies, which call the same out-of-line B-tree
   Iter::next: 0x37c2a90 is called at 0x41765b3, inside 0x41763b0, a window of that packet. That packet's README
   says the writers compile to other bodies with the hints of src/node115-base/src/l1_map.rs.
2. harness/Cargo.toml: codegen-units = 3 for the bin crate (narrow2: 4).

Result (offline.log)
--------------------

| build | codegen units | hint | size | insns | equal normalized | equal, registers masked | call encodings (e8, ff15) | call sequence equal | out-of-line btree Iter::next |
|---|---|---|---|---|---|---|---|---|---|
| recorded | 3 | no | 2309 | 520 | 378 | 450 | (13, 6) | True | 1 |
| control-cgu4 | 4 | no | 2191 | 503 | 281 | 366 | (14, 6) | False | 0 |
| control-inline-hint | 3 | yes | 2594 | 595 | 216 | 384 | (12, 7) | False | 0 |

Target: 2367 B, 543 instructions, call encodings (13, 6).

- Observation: with the recorded flags, the rebuild now has the target's sequence of 19 call encodings and calls
  B-tree Iter::next out of line in the final follower walk, as the target does at 0x44ae243. narrow2 reached this only
  with the diagnostic flag -import-instr-limit=58, which is not part of the recorded build. That flag is no longer
  needed: the cause is the source form of the L1Map iterator plus the unit split, not an LLVM option.
- Observation: control-cgu4 calls the L1Map iterator's next() itself out of line (2 calls); control-inline-hint
  inlines both levels. Each change alone does not give the target's call shape.
- Diagnostic build (diag-print-imports in offline.log, -Cllvm-args=-print-imports; it gives the same body as the
  recorded build): ThinLTO imports the l1_map iterator's next() into cgu.1 and two B-tree Iter::next instances, one
  into cgu.0 and one into cgu.1. The legacy symbol hashes do not show which key/value types each instance has, so
  this does not show which walk each import serves. Inference only: the import of the L1Map dispatch is what lets it
  be inlined into add_deposit while the call to the B-tree Iter::next of the follower map stays.
- "equal with registers masked" is a second difflib count over the same normalized instructions with every register
  name replaced by R. It is a closeness measure only.

Unknowns and next step
----------------------

- Inference: the remaining differences are mostly register assignment. The target hoists 0x8000000000000000 into r12
  at entry (used by the overflow path of the first saturating add) and rematerializes it in r12 before each L1Map
  walk; the rebuild loads it into rax/rcx/rdx at each use. The target keeps self in r15 and the deposit in r13; the
  rebuild spills self to the stack.
- The ratio helper: the target tests a < 1e-7 as its own branch and then ORs the finiteness test of a with a
  precomputed test of the total; the rebuild folds all three into one OR chain. Writing the a < 1e-7 test as a
  separate early return gives the same body (not committed; no claim rests on it).
- The real crate graph behind the 3-unit split is not known; 3 units is a fit for this harness, not a claim about #115.
