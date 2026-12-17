# RE-005 #3907 / serialization / part 25

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Tested parent eaaf1086bdb50388144b27258334bf68aa187587 with the accompanying source additions.

## Evidence

Change types: non-ui

Proof of change: The standalone size crate previously stopped at scalar
count_u32/count_u64. Its input_only_driver exercises five scalar ABIs and
its smoke and adversarial tests cover individual calls. The new
src/node115-varint-size-state/round_ref.rs composes the existing no_std
count_u64 with the checked final increment and identifies the first failed
operation. It is imported by path by the integration test and comparison
driver. It is not re-exported by lib.rs. An initial edit to lib.rs failed
make verify because fixed20 and octet record packets pin its digest.
Restoring the original library preserved both packets. Cargo.toml and
Cargo.lock specify no external dependencies.

Runtime logs: offline.txt contains complete Capstone disassembly and raw
comparison summaries from the verifier below. ELF VAs and file offsets are
both recorded. The verifier reads three actual .eh_frame FDEs using their
shared zR CIE and checks the indexed ranges against the capture.

Observed on #115:

* 0x542cb90 loads the leading qword and calls 0x5822850 at 0x542cbac
  with a counter pointer from state+16. It stages bytes +8 through +71
  on the stack and a pointer to +72, then calls 0x59680a0 at 0x542cbf6.
* The nested function passes eight consecutive qwords to 0x5822850
  (0x59680bc through 0x5968177) on the same counter. Each successful
  tag is 8. At 0x5968186 it reads the counter directly, branches on MAX
  to 0x59681be or increments once. It never loads the staged pointer.
* The scalar's 3/5/9-byte arms store +1 before checking payload space.
  Both failure sites prepare 0x64b0ef0 and call via slot 0x64df520.
  The interpreter stops at these calls. On success it checks the outer
  result tag and returned pointer. The 14 unvisited instructions are
  non-8 result copies and jumps, listed in the log.

Inference: round and signature names follow RE-008-alt-consensus-writers
and RE-008-alt-consensus-encode. Trailer denotes a size contribution only.
Word(0..8) and Trailer are diagnostic projections of the stopping PC and
call order. No native error enum, panic, aliasing, full layout, wire bytes,
helper target, relocation closure or new compiler identity is claimed.
All three windows already have catalogue matches. No new registration or
gate credit. The original scalar freeze remains separate.

## Replay from repository root

Test results: four Cargo tests pass. Both independent driver builds
(rustc 1.95.0 59807616e, LLVM 22.1.2, edition 2021, overflow checks on,
opt-level 0 and 3) match the static interpreter for 6,715 rows each.
Stop codes 0 through 8 identify the word, 9 the trailer and 10 success.
79 vectors cover threshold neighbors, rotations and isolated fields at
counter zero and MAX minus 0 through 83. The in-memory displacement
mutation at 0x5968170 redirects the final load to the previous word.
With 16 bytes free and only word 8 equal to 2^32, partial overflow with
7 free becomes success with 6 free. No captured code runs.

```sh
p=research/work-items/RE-005-node115-part-serialization-25-proof
s=src/node115-varint-size-state
make doctor
make verify
CARGO_TARGET_DIR=$PWD/work/25-target cargo +1.95.0 test --offline --locked -j2 --manifest-path $s/Cargo.toml
python3 $p/verify.py >work/25-replay
cmp work/25-replay $p/offline.txt
(cd $p && sha256sum -c MANIFEST.sha256)
```
