# RE-006 #3915 · One spot registry across both class checks

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 42f0c1d3b702717804aa602d0fa8b689bd6919e5.

## Evidence

Change types: non-ui

Proof of change: Previously check_limited required an independent class
answer even though Book had just used the same registry. In
src/node115-order-group-admission/src/conversion, spot.rs now implements
the shared classification and consumer.rs uses it via check_classified.
The driver traps supplied class and restriction callbacks.

Observed ELF VAs (text offsets subtract 4096). The 0x55650b0 first-row
path reaches 0x46aa5af for plain markets. Only class zero survives.
An encoded outcome instead selects a side, follows the token vector to
the market and checks the reverse mapping. Both routes then use the
market's first token at 0x5af1d03. At 0x5af1d16 the arguments are
state+0xd8 and that token. Both class calls use slot 0x64e4ec8,
0x3c07600..0x3c077a0. Set membership takes precedence (one).
Otherwise a missing link gives zero, a dangling link one and a live
outcome two. Class one yields 0x195. Two checks spot+0x228 for exactly
one and then stores 0x193 and byte 7. Other bytes reach the next call.

Test results: From repository root on Linux with Python and Capstone

    p=research/work-items/RE-010-node115-order-group-admission
    bash "$p/spot-policy/check.sh"
    bash "$p/spot-limits/check.sh"
    bash "$p/spot-roundtrip/check.sh"

Runtime logs: offline.log includes rustc 1.95.0, FDEs, relocations,
input and output hashes and visited class and caller instructions.
Debug and release each passed 23 tests and 768 static differential
cases. Of 192 reaching the second class result, 64 returned each tag.
16 produced 0x193. Changing restriction 2 to 1, removing set hits and
dropping dangling links changed 16, 64 and 96 records respectively.
Each record compares 345 bytes including heap events and remaining
queries. Same synthetic scratch, inactive field padding, heap hooks
and handoff boundary as spot-limits. No active byte masks. Both sides
and markets use empty or singleton indexed maps and leaf sets. Logical
Rust maps assume valid indexes. No hash probing, codegen comparison,
registration or full gate claimed. User and blocked-token answers are
still supplied. Next follow 0x5af1d54 through the three linked maps.
