# RE-006 #3915 · Outcome backlink rejection before spot capacity

Orderbook on Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fb764536ae8a8df820306625b7bab2b5a54fe630.

## Evidence

Change types: non-ui

Proof of change: check_classified previously accepted an independent
blocked_token answer. Book::check_first in
src/node115-order-group-admission/src/conversion/consumer.rs now binds
the market resolution, scale, policy and token lookup to one registry
before returning a first-row handoff or releasing input on rejection.
The test driver traps every SpotChecks method except blocked_user.

The earlier RE-004-order-host-checks-115 check_c model established the
isolated predicate. Here the 0x55650b0 path reaches 0x5af1d54 via
0x517c040 and 0x5af1ba0. Slot 0x64e4ed0 resolves to the FDE
[0x3c09af0,0x3c09c8a). The replay asserts state+0xd8 and the first
token at the call. Relative to this argument, the first map provides
the outcome used by class lookup. At +0x48 a second map uses that
outcome to find the last key. The map at +0xd8 has stride 120, key
at +112. The compare at 0x3c09c49 requires its +48 word to equal the
original outcome. Missing rows or a mismatched word return zero.
A match stores 0x192 before capacity, even when capacity is absent
or base decimals would take a cold exit. Names are inferred roles.

Test results: From repository root on Linux with Python and Capstone

    p=research/work-items/RE-010-node115-order-group-admission
    bash "$p/spot-backlink/check.sh"
    bash "$p/spot-policy/check.sh"

Runtime logs: offline.log records FDEs, relocation, original visited
instructions (ELF text offsets subtract 4096), tools and hashes.
Rust 1.95.0 debug and release each passed 23 tests, 2160 differential
cases and the 768-case regression in regression.log. Formatting and
Clippy passed. Of 864 calls, 72 hit, 792 missed. Replacing each of the
wrong middle key, absent last row, wrong final key and wrong backlink
with a complete link changed 72 records each. Keys include zero,
41 and u64::MAX. Both outcome sides and plain markets are exercised.

The 345-byte comparison preserves spot-policy heap and scratch hooks,
inactive byte padding and the stop before the next preparation step.
Invalid decimals compare the cold stop and preceding events. No active
output masks. Synthetic empty and singleton maps only. Valid logical
tables assumed, with no hash probe or corrupt index equivalence claim.
No compiled match, registration or gate requested. Next replace the
user query at 0x5af1ce4 into 0x57f8ff0.
