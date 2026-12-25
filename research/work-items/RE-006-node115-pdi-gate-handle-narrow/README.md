# RE-006 (issue 3915): pdi gate handler 0x2c3c800 (partial, narrows)

- Target Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses.
- Status: partial, narrows. No window is registered and no byte credit is claimed. The model is 880 bytes, the
  target 891; 13 normalized instruction lines differ (offline.log).
- Toolchain: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units (harness/Cargo.toml). The base
  crate (L1Error, Address) is a copy of the one in RE-007-i3920-pdi-refresh.
- Evidence: offline.log holds every number below. narrow.py prints the target facts; with --rebuild it builds
  harness/ in a fresh temporary target directory, compares the linked body (normalized objdump listing) and runs
  tools/unwind_compare_115.py on the compiled object.

## Owner

- The call of 0x2a88380 (pdi user refresh, registered under dex-registry) passes r9 = 0x644d840, a
  core::panic::Location (RELATIVE to 0x438d15 = l1/src/exchange/impl_abstraction.rs, line 279, column 28). A
  track_caller location names the file of the call expression, so the refresh call is written in the exchange
  sources. RE-001-node115-function-owners/owners.tsv.gz gives lead component:dex-registry by its one caller
  (0x2bdd9ac). This packet names exchange as the likely owner; nothing is registered, so no attribution is made.

## Observations (binary, offline.log)

- Arguments: rdi result (0x70 bytes, no sret return in rax), rsi state, rdx 20-byte address passed indirectly,
  rcx pointer x, r8 action passed indirectly (Strings at +0x10, +0x28, +0x50 are freed on the error path).
- kind = byte +0x3c of the record returned by 0x2a8a770(state, copy of address). 4 is the gate's own case.
- Gate: kind 4 tests state+0x7b8; other kinds test state+0x7b9, then kind < 2, then kind 3 goes on, kind 2 tests
  x (qword load, cmp eax, 2) and then state+0x42af with a compare that no branch uses: both outcomes reach the same
  submit block (call 0x2c3d6a0 and return).
- Main path: 0x239e390(copy of address, state), error tag other than 0x1a2 is returned; dex = state Vec at +0x7c0
  element 0 (0x510-byte elements; an eager error 0x156 is built and dropped through 0x44e0810, unwrap panic if
  empty); 0x2a88af0(state, address, dex+0x58, 1, 0, x, kind == 4); result = 0x2c3d6a0(action, state); then kind 4
  calls 0x2a88380(state, address, id, 1, 0, location), else 0x2a83ef0(state, address, id, 1, 0, None, None) and
  drops its error through 0x2aae850.
- LSDA: the 0x2a88af0 call has its own landing pad (call-site entry at +0xce, length 0x1e) that only jumps to the
  shared action cleanup.

## Inferences (codegen-constrained, not proven source text)

- The callees take the address by value and may write it: with read-only stubs LLVM passes the caller's pointer
  instead of the two copies.
- The handler is internal to the caller's codegen unit: as a global symbol it returns the sret pointer in rax.
- The last argument of 0x2a83ef0 is 16 bytes (Option of u64 in the model): with a u64 the frame is 16 bytes smaller.
- A value with drop glue whose drop folds away lives only across the 0x2a88af0 call: this gives the extra
  forwarding landing pad (model: a unit Result kept alive across the call).
- The sibling 0x2c3b470 (2264 bytes, not compared) has the same gate with two more parameters: for kind 2 it tests
  x, then (not state+0x42af) or a bool parameter, then a u64 parameter against 0, and only then calls 0x2a83ef0 with
  Some(that u64). The dead compare in 0x2c3c800 fits that gate with those parameters fixed, but no source tried here
  reproduces it (the forms tried are listed under Negative results in offline.log).
- Names, the state layout outside the read offsets, the stand-in callee bodies and the error enum are inventions of
  the harness.

## Open differences (model vs target)

1. state+0x7b8 / 0x7b9 are tested with test byte,1 in the target, cmp in the model.
2. The kind-2 x test and the dead state+0x42af compare are missing in the model (17 bytes).
3. The model tail-duplicates the resume block after the result drop (6 bytes more than the target's jmp).
