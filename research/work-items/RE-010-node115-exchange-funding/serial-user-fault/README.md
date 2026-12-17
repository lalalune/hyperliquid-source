# RE-010 #3919 exchange mutations before a later user fault

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 31789b3c3de9c753797ee597c3144503a456f5bf. From repository root run
`bash research/work-items/RE-010-node115-exchange-funding/serial-user-fault/check.sh`.
Only independent Rust and offline static analysis execute.

## Evidence

Change types: non-ui

Proof of change: Prior user-rate-lookup stopped at a successful single-position
return. Here [probe.py](probe.py) interprets the serial mapper from ELF VA
0x3914040 through two calls at 0x391419a and exactly one return. It stops
inside user two at 0x4205d91 (index) or 0x4205d82 (range). The observed
indirect slots resolve to 0x1680cbf and 0x1680c10. No handler is entered.
Each run checks the pending record count at rsp+0x50 and record key stores
at 0x42057ef. The second user's capacity-five deque starts at slot four.
The valid trailing asset 10000 uses oracle zero. Input prices distinguish
an index equal to length even for size zero, an unsigned high price times
-1, and signed multiplication overflow. Branches at 0x4205643 and
0x4205aa9 precede the respective zero-size shortcuts.

Test results: [compare.rs](compare.rs) calls FundingLedger::distribute.
48/48 streams agree with the static target across both timestamp states,
four failures, zero to two preceding positions and both mode orders.
Timed runs retain user one's debit of 40 and the second user's completed
prefix (charges 20 then -15 when both present). Untimed runs write none.
Neither path changes the failing or following position or third user.
Changing the first accumulator displacement or isolated destination in
the evaluator breaks agreement. Both exchange suites pass (12 tests).

Runtime logs: [offline.log](offline.log) records FDEs, bytes, versions,
hashes and raw rows. Columns are time presence, failure fixture, prefix,
mode, observed fault class (range = 1), key, then each user's cross word
and each position's isolated word and three accumulators in key order,
unsigned. The diagnostic mapping is inferred. Parent allocator and
logging contracts apply. Serial order only, no parallel scheduling,
unwinding, returned error ABI, byte masks, compiled identity or gate claim.
Next resolve position tree iteration across internal entries.
