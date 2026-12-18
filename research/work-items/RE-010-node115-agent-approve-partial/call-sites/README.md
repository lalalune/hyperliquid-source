# Approval writes on Linux x86-64 node #115

RE-010 #3914. SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The primary and named approval verifiers failed their archived report
comparison on two clean checkout paths. The linked body digest differed
while the target and instruction comparisons agreed. Independent offline
Rust 1.95.0 checks on the two workers reproduced the original behavior
and exact partial results. The named probe had two different linked
layouts, even on a single operating system. The exact cause is unresolved.

Run both existing approval tests for fresh builds. Each still requires
two identical compiles and the original callee, GOT, behavior, instruction
and residue checks. The stored comparison uses the original source digest.
The second layout is accepted only by full digest, exact instruction
starts and a one-to-one correspondence between call destinations.
The utility distinguishes E8 immediate calls from FF 15 GOT calls. The
printed addresses are signed offsets from the function start, not target
addresses. These are the only changed operands. Other layouts still fail.

Run python3 -B check.py here to replay the two named bodies and the
primary body, plus corruptions at every byte. The source archives,
original four primary and seven stack-masked named differences, and
partial classifications are unchanged. None of these linked variants
receives additional byte credit.
