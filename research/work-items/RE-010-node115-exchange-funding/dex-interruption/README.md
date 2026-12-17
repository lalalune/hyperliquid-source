# RE-010 #3919 exchange funding interruption across DEX rows

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 33e51cbf7ccb2e95ac77fae7e5937625645b578e. From the repository root run
`bash research/work-items/RE-010-node115-exchange-funding/dex-interruption/check.sh`.
Only local Rust and static Python evaluators run. Tool versions and source
hashes appear in [offline.log](offline.log).

## Evidence

Change types: non-ui

Test results: 12 focused tests passed. The base tested a synthetic callback
stop and single-row settlement separately. The new test in
src/exchange/tests/funding.rs exercises begin_block_and_settle across two
rows with a shared asset 0 rate, stopping on either row or neither.
No production change was necessary.

Proof of change: [probe.py](probe.py) evaluates unrebased ELF VA
0x2bdfde8..0x2be01b4 in the begin-block FDE. At 0x2bdfe9e it checks the
row stride, map pointer and timestamp and supplies each row through the
[parent evaluator](../README.md) with its first two-account fixture.
The separate memory images share logical inputs and transfer the three
returned vector words. On success the observed capacity 4 and length 2
lead to a 288-byte release at 0x2bdfec3 before clearing length at 0x2bdffa4.
Changing the shift by three to two fails the size check. With stale leverage
7 the inner evaluation stops at 0x44833fd after balances become 76 and 124.
Final sample lengths for first stop, second stop and success are respectively
[2,2], [0,2], [0,0]. Rust agrees on all three, including the untouched account.

Runtime logs: [offline.log](offline.log) retains FDEs, slot resolutions,
instructions, ordered observations, corruption result and Rust tests.
The rate map contents, worker scheduling, allocations and release implementation
are contracts. The sample vectors supply lengths only. No unwind, recovery,
native ABI or compiled identity claim. No masks, registration or gate changes.
Next check resets across internal sample tree nodes.
