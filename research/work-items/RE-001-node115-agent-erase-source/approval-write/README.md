# RE-010 #3914 · Approval writes on decoded tracker state

l1-shared, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 13b0e01d07aff7dde0c8616d0a589eb63c0961e9. Run at repository root
`bash research/work-items/RE-001-node115-agent-erase-source/approval-write/replay.sh`.
See offline.log for FDEs, selected linked VAs and bytes, tools and
checks. The sibling primary-write replay supplies the detached target
model and earlier controls. Its complete new output goes to ignored
work/approval-history.log. The historic logs remain unchanged.

## Evidence

Previously primary and zero-key erase required validated dates and
there was no named insertion into these decoded collections.
apply_approval in src/node115-agent-erase-state now joins all three
after name parsing and account checks. Caller 0x2c75620 adds 6 and
0xed4e00 seconds through slot 0x64e0f78. A signed date comparison,
then unsigned seconds and nanos, rejects strictly outside the interval
with 0x58 before checking pending membership. Both bounds saturate at
the calendar maximum. The upper leap-nanosecond adjustment follows the
same positive duration helper as the lower bound. The writer matrix
uses ordinary clocks.

0x2c75e79 selects bonus 10 on membership. 0x2c75f54 checks 10^7.
0x2c75fd6..0x2c75ff9 computes the capped volume quotient plus ten.
The multiply-high shift divides by 10^10. The multiplier is the ceiling
of 2^97 / 10^10 and its product excess over 2^97 is below 2^33,
so even a u64 input cannot round a remainder into the next quotient.
R9 reaches 0x3be7200 through the relocation at 0x64e7ee0. The observed
bonus range 0..80 cannot overflow the doubled value plus three.

The named writer rejects invalid byte lengths before reverse hits.
0x3be73f0 advances 56 bytes. Equal length and bcmp success displace
the first row, reusing the singleton pending write and retaining the
old reverse mapping. Append compares three full public owner constants
at 0x7c936d..0x7c93a9 before the unsigned length check. 0x3be78c2
stores 0x5a and the limit at +8. Static data constants are independent
of the caller's chain membership.

## Comparison and limits

check.py translates the synthetic initial state and frozen outputs of
RE-010-node115-agent-approval/writes.jsonl into tracker tuple inputs.
The release probe compares decoded state with sorted reverse pairs,
including untouched nonce sentinels. Each numbered result gives input
index, status, cap or zero and expected tuple SHA-256. All 167 writer
cases agreed. Ten additional cases.jsonl decisions probe deadline edges
including nanosecond offsets. Six changed inputs broke state agreement.
The sequential Rust test checks replacement above cap and the order
of pending and deadline errors. Both states use the same decoder, so
common decoding errors may escape. Inputs supply resolved names, expiry,
membership and aggregated volume. Vault collection, physical table
layout, malformed clocks and logging side effects remain outside scope.
No target execution, codegen comparison, masks, registration or gate
request. Next trace the pending expiry consumer and reverse removal.
