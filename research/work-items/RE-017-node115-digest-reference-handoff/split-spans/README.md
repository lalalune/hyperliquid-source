# RE-009 #3923 ABCI flat history suffix copy arguments

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 1895f8c2f370a00094eb8c97e233cb339ea51498. Static ELF VAs.

## Evidence

Change types: non-ui
Proof of change: split-allocation ended at allocation success. Both
1276-byte split FDEs (0x4de4560 and 0x4de55d0) now have both suffix
paths checked from +0x38f through +0x45e exclusive. Rust timer.rs
VoteHistory::split_off at 0x1c150 uses +0x23a..+0x2dc. The node
calls at 0x4de4936 and 0x4de4975 and their siblings reach 0x64df508.
Rust uses 0x53200. Both slots import memcpy@GLIBC_2.14.

Runtime logs: results.json includes raw instructions, FDE hashes,
relocations, argument and store coefficients and mutation offsets.
Run at repo root with Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42,
Rust/Cargo 1.95.0 on Linux x86-64.

    d=research/work-items/RE-017-node115-digest-reference-handoff/split-spans
    python3 -B "$d/verify.py" | diff -u "$d/results.json" -

## Implementation and comparison

Assume source S at input +8, destination D in rdi, normalized head H
in rdx, H+F in r13, second length B in r12, split rank K in rax,
suffix count F+B-K in r15 and the capacity spill. F is the first
physical slice length. r14 addresses input and rbx output. Static
linear forms track byte arithmetic modulo 2^64 across each arm,
dropping caller-saved values at calls. Use valid nonaliasing deques
with K <= F+B. The unsigned subtraction chooses the second arm on equality.

* K < F copies F-K rows from S+80(H+K) to D then B rows from S
  to D+80(F-K), including a zero-length second call when B is zero.
* K >= F copies F+B-K rows from S+80(K-F) to D, even at the end.
* After the last call input length becomes K. Output words are
  [F+B-K,D,0,F+B-K]. The node stages fields on stack and writes
  head and length first. Rust stores directly in field order.

Test results: two clean offline locked history-rank ThinLTO builds
with overflow checks agree. All 50 instructions per node slice and
42 compiler instructions covered across both arms. 27 rejected changes
to shifts, branch opcode and call displacements across three slices.
No masks or byte identity claim. Caller entry assumptions, dynamic
binding, unwinding and complete split identity remain open. No captured
execution, registration or gate. Next check the incoming slice lengths
and both owned results across the wrap.
