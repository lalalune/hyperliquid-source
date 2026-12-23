RE-002 (Refs 11389): where the partial vendored-crates rows of node #115 differ
=================================================================================

Scope: the 28 node115 windows with dependency vendored-crates whose non-relocation bytes differ from their
registered candidate, as listed in research/catalogue/byte-coverage.json at the commit named in offline.log.
This is a written explanation (issue 11389, remaining-work item 1). It registers nothing, changes no window
and claims no bytes. The compared candidate bodies are frozen in candidates.bin and rows.json, so the check
does not move when the registry changes.

Method: classify.py disassembles the #115 bytes and the candidate body of each row with capstone at the same
offsets and describes every instruction that covers a recorded differing byte. classify.py --check
recomputes classes.json from the ELF and the frozen bodies.

Observations (classes.json, offline.log)
- 3 rows (0x29e9260, 0x29e9a40, 0x36e0eb0; 375 B) are stale in that catalogue snapshot: their recorded
  differing offsets are already equal in the candidate now registered. f91a926be1 replaced those candidates.
- 12 rows (27,855 B) differ ONLY in movabs 64-bit immediates; every other instruction, length and operand is
  equal. The immediates come in pairs (2, 4 or 6 per row). The same #115 pair (52b285dcc4b367fb,
  de78858330543857) appears in the three http Extensions rows 0x14da3d0, 0x16d0190 and 0x29f6e50 and nowhere
  else in .text; the axum path_router pair (277541aff18618c2, 7034197ead8d34b9) appears only in its two
  rows 0x2a8e250 and 0x2a8e9e0.
- 7 rows (4,366 B) differ only in displacements or immediates of otherwise equal instructions: struct field
  offsets (0x176bce0 +0x138 vs +0x128; 0x29efc10, 0x2a93c50, 0x2aac2a0, 0x2aadfc0) and two stack-slot
  swaps (0x298d2f0, 0x298e150).
- 6 rows (3,238 B) differ in instructions: different registers or opcodes (0x15d0080, 0x1718220,
  0x29951e0, 0x29e3690) and add/inc selection (0x58ca280, 0x58cd140).

Inference
- The 12 imm64 rows hold TypeId constants: rustc 1.95 TypeId is a 128-bit hash, and TypeId::of::<T>()
  compares or hashes as two 64-bit immediates. These functions are http Extensions, axum extractor, matched
  path, path_router and hyper h1 role code that keys maps by TypeId. The generic code is right; the type
  argument is not. A TypeId hashes the defining crate's StableCrateId, which comes from cargo -C metadata,
  so a candidate matches only with the exact type and the exact crate metadata (package version, features
  and dependency graph). A same-name stand-in type cannot reproduce these 16 to 48 bytes.
- The 7 operand-constant rows have the right generic function and a type argument of the wrong size: the
  target offset gives the size of the right type, as the issue says for most partial rows.
- The 6 instruction rows need a different source form or build setting, not only another type.

Unknown
- Which concrete types the 12 TypeId pairs name. Nothing in this packet proves the TypeId reading
  byte for byte; it follows from the instruction pattern and the per-type repetition.

Others: 0x2e5ef30 is under active work (b2fca1c40f); the hse/hse2 drop rows are being superseded in bulk
(f91a926be1). Check origin/main before starting any row from this list.

Correction (run 14, 2026-12-23)
Observed (store_order.py, output in offline.log): 2 of the 7 operand-constant rows, 0x298d2f0 and 0x298e150
(alloy_primitives FixedBytes deserialize via serde_json), have equal mnemonic sequences and equal non-relocation
operands except one pair of adjacent stores: target writes the dword at [rsp+0x3b] before [rsp+0x38] (0x33 before
0x30 in the second row); the candidate writes them in the other order. Both stores copy the same two overlapping
dwords, so the two orders have the same effect.
Inference: these two rows are an instruction-scheduling difference, not a wrong type size. The constants
0x14 and 0x20 moved into r8d before the shared call suggest FixedBytes<20> and FixedBytes<32>; that is not proven.
Above, read the operand-constant class as 5 rows plus these 2 store-order rows. classes.json is unchanged.
Unknown: which build input (LLVM version, target-cpu, inlining context) reorders the stores.
