# RE-007 outcome leg plan builder (0x3c02d40)

Risk 3916 lane, Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses in hex.

| Function | Bytes | Equal outside relocation fields | Relocations |
| --- | ---: | ---: | --- |
| 3c02d40..3c02f46 | 518 | 482/482 | GOT grow_one 43bbf00, malloc, sdallocx (2), handle_alloc_error, PLT _Unwind_Resume (4) |

[verify.py](verify.py) builds [src/lib.rs](src/lib.rs) twice with Rust 1.95.0
(ThinLTO, 16 codegen units, prefixed jemalloc), checks that both builds are
identical, compares the function with the target outside its nine relocation
fields and checks each relocation destination in the target. Eight corrupted
inputs are rejected. The raw log is [offline.log](offline.log).

## Observations

* No direct caller. One GOT slot holds 3c02d40; the three UserOutcome executor
  copies call it indirectly at 283bae2, 567cd62 and 567d752 (verify.py checks
  the `ff 15` call and the RELATIVE slot).
* The argument is a 48-byte value passed by pointer: a `Vec` of 16-byte pairs,
  then three words (outcome, units, token). All three words are read before
  the loop, which needs the destructuring `let Input { .. } = input`; reading
  the fields through `input.` keeps the pointer and reads them late (503 B in a
  development probe).
* units 0 gives word 3 at offset 0 and frees the pair vector.
* Otherwise each pair becomes a 24-byte leg (pair, units), pushed one by one
  with `grow_one` (no capacity reservation). Then a one-element vector with
  (outcome, token, units) is allocated (0x18 bytes). The result holds word 2 at
  offset 0, the one-element vector at 0xa8, the per-pair vector at 0xc0 and
  byte 2 at 0xd8.

## Limits

* Names are inferred. The 0xa8-byte value at offset 0 is a stand-in (`Kind`)
  for a type whose word 2 the node writes and whose word 3 is the niche of the
  outer `Option`; its other variants only model size and niche.
* Which vector is the debit and which the credits is not established here.

## Attribution

The owners table has no owner for 3c02d40 (no direct caller). It is
registered as risk with 3c00bd0 (RE-007-i3916-outcome-split-amount): both sit
among the spot clearinghouse functions and are called through GOT slots by the
action-wire UserOutcome executors.

## Reproduce

    python3 research/work-items/RE-007-i3916-outcome-leg-plan/verify.py
    python3 tools/run_tests.py --only tests/test_outcome_leg_plan_115.py
