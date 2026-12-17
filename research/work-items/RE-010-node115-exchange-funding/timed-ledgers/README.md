# RE-010 #3919 exchange distribution time at the ledger boundary

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9fe977a0cf8dbffbf2abff05eab1629d5bc7f365. MIT. From repository root

    d=research/work-items/RE-010-node115-exchange-funding/timed-ledgers
    bash "$d/run.sh" >work/timed.log
    cmp "$d/offline.log" work/timed.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: Previously distribute_to began after the gate and passed
only the index, ledger and shared rates. Distribution::run now takes the
owner words, commits the interval before reads, passes unrounded words
to each callback and distinguishes a skip from completion and both stops.

Inside the 0x2bdf8f0 FDE, owner-clock evaluates from ELF VA 0x2bdfa26
through the guard. On entry the timer call at 0x2bdfb58 is contracted.
0x2bdfb62..0x2bdfb78 saves the owner time in stack +0x300 and +0x308.
Resume at 0x2bdfbb8 with the paired-ledgers fixture's preallocated missing
vector and map insertion contract, replacing initialization only.
At 0x2bdfe73..0x2bdfe9e the original copy feeds RCX at the indirect
call via 0x64e78a8 to 0x44770f0. Observe twelve bytes there before
the normal return or injected stop. Completed rows clear in order.

Runtime logs: offline.log includes tool versions, source hashes, bytes
and output. Columns start with three time words, period, previous bucket
and callback stop index (two means success), followed by entry flag and
stored bucket. Entered rows show three words per call, a colon, row and
seven rate bits per call, then ten sample lengths. The final pair is a
fresh guard evaluation with the same timestamp and persisted bucket.

Test results: both profiles agree on 48 cases including 24 skips, eight
completions and 16 interruptions. Every repeat skips. Rust repeats with
unequal counts to expose premature diagnostics. Three snapshot operand
mutations change both timestamps. Seven crate tests per profile pass.
Replay of owner-clock matches all 418 streams and controls, excluding
only the two changed Rust input digest lines from log comparison. Use
8a0a0c102f1191c6a410db950dfa8acdf7beb8c4 for its historical hashes.

Static only. The repeat tests a state projection, without claiming actual
recovery after a fault. Timer, allocation, ledger internals and unwinding
remain contracted. No native execution, code match, registration or gate
change. Next trace these three words into successive pending payment records
and stop on a later position before the vector returns.
