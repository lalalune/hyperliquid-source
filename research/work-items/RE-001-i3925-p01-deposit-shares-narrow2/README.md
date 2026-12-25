RE-001 (issue 3925): vault deposit share update 0x44ad9e0, second narrowing (partial, narrows)
===============================================================================================

- Component vaults. Target Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses.
- Status: partial, narrows. No window is registered and no byte credit is claimed. The function is not byte-identical.
- Builds on RE-001-i3925-vaults-deposit-shares-narrow (vaults lead). That packet's observations, roles and harness
  layout apply here; narrow2.py imports its disassembly helpers (norm, disasm). harness/ is a copy of that harness
  with three source lines changed in harness/bin/src/vault.rs (listed below).
- Toolchain: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 4 codegen units for the bin crate.
- Evidence: offline.log holds every number below. narrow2.py prints the target facts; with --rebuild it builds
  harness/ four times, each in a fresh temporary target directory, and compares the linked body.

Source changes against the lead harness
---------------------------------------

1. saturating_add(equity, deposit) instead of saturating_add(deposit, equity) (target adds rcx + rdx).
2. total as f64: if total > 0 { to_f64(total) } else { 0.0 }. Observation: the target tests the sum (> 0) and only
   then converts max(sum, 0) / 1e6, else stores 0.0 (0x44add10..0x44add2b); a plain to_f64(total) has no branch.
3. Final follower walk: self.followers.iter().for_each(|_| {}) instead of a summing map. A count() form adds an
   overflow panic (one more GOT call); a for loop makes LLVM clone the amounts loop (observed during development,
   not in offline.log, no claim rests on it).

Rebuild result (offline.log)
----------------------------

| RUSTFLAGS | size | insns | equal normalized insns | call encodings (e8, ff15) | call sequence equal |
|---|---|---|---|---|---|
| recorded (empty) | 2594 | 595 | 216 | (12, 7) | False |
| -Cllvm-args=-import-instr-limit=57 | 1919 | 436 | 117 | (16, 4) | False |
| -Cllvm-args=-import-instr-limit=58 | 2338 | 529 | 378 | (13, 6) | True |
| -Cllvm-args=-import-instr-limit=59 | 2626 | 599 | 216 | (12, 7) | False |

Target: 2367 B, 543 instructions, call encodings (13, 6). The lead packet's rebuild had 199 equal instructions.

- With the recorded flags the rebuild inlines B-tree Iter::next in the final walk; the target calls it out of line.
- The import-instr-limit flag is NOT part of the recorded build. It is a diagnostic model of the ThinLTO import
  decision: at 58 the children walk of step 2 imports Iter::next and the final walk does not, which is exactly the
  split the target shows, and the order of the 19 call encodings then equals the target's. At 57 both walks call it
  out of line, at 59 both inline it. This localizes the main structural residual of the lead packet to one import
  decision; it does not say what in the real crate graph causes it.

Unknowns and next step
----------------------

- What makes ThinLTO keep the final walk's Iter::next out of line with the recorded flags (instance size, crate
  split, or a caller-count effect). A real match needs that cause in source or crate layout, not the flag.
- Remaining differences at limit 58 are mostly register assignment and spill placement around the equity recompute
  (the target spills only inside the deposit > 0 branch) and the frame layout.
