# RE-004 #3908 — quotient and price fields through the batch consumer

Assets, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `103151d649acd33863f7d6ce79febea0281bbbcf`. Independent MIT Rust in
`src/node115-spot-scalar-conversions/src/lib.rs`. The parent batch packet
left the quotient's fate open. This follows the other-discriminator route
identified by RE-010-twap-cancel-path-115 and compares the actual divisors
for this consumer against the recurrence from RE-004-node115-spot-price-divisor-table.

## Reproduce

From the repository root run
`bash research/work-items/RE-004-node115-spot-amount-batch-handoff/dual-divisor-consumer/replay.sh`.
The offline log includes tool versions, Cargo.lock and source hashes, ELF
sections and FDEs, selected bytes and direct builds at opt levels 0 and 3
(edition 2024, host default linker). Only independent Rust runs. The same
packet's build.sh on base failed to import batch_scalars (before.log).

## Evidence

ELF VAs, .text file offset VA minus 4096. Both complete FDEs decode.
The log retains the relevant producer blocks and the entire consumer.
In [0x2d36860,0x2d3764c), 0x2d36a84 calls 0x22e5090. On tag 0x1a2,
the producer saves +8 in RCX and +0x10 in AL. Overlapping MOVUPS copies
stage bytes from rsp+0x221, +0x231 and +0x240. verify.py tracks individual
byte origins through the decoded loads and stores. For AL other than 2,
0x2d36d3d leads to 0x2d36e42 with RSI=rsp+0x30. Result bytes 24..63
inclusive map to argument bytes 16..55 including the quotient. This route
bypasses the +8 rewrite at 0x2d36bb3. The alternate route remains excluded.

At [0x2a80cb0,0x2a8113f) R14 saves RSI. Pair index +0x10 selects a
32-byte row. The prior quotient +0x18 and separate scaled double +0x20
go to distinct stack slots +0x40 and +0x70. Token rows have stride 0x158.

| Conversion result | Consumer argument | Consumer output | Operation |
| --- | --- | --- | --- |
| +0x20 | +0x18 | +0x38 | unsigned quotient divided by table at 0x60d448 indexed by base +0x48 |
| +8 | +0 | +0x28 | unsigned first value divided by table at 0x5ed748 |
| +0x30 | +0x28 | +8 and +0 | same division and separate nonzero flag |
| +0x10 | +8 | +0x30 | low bit |

Zero quantity skips the first division. Both prices still require quote
then base bounds checks and checked byte subtraction of base +0x48 from
quote +0x49. Underflow reaches 0x2a81100. Each value converts to binary64
before DIVSD. Price and side names are positional inferences. The result
view uses initialized synthetic storage and reads only selected bytes.

## Implementation and comparison

Change types: non-ui
Test results: Each build matched 4,614/4,614 fixtures including skipped
branches, high-bit indices, both missing tokens, underflow with zero inputs,
all 256 indices of both tables and u64 extremes. The prior unsigned-scale
replay and three locked offline Cargo tests passed.
Proof of change: Both RIP-resolved 2048-byte tables match successive
binary64 multiplication by ten at every entry. Rounding the integer once
differs at 195 entries per table. Shifting the 0x2d36adc load one byte
breaks the expected provenance even with the ELF digest unchanged.
Runtime logs: before.log and offline.log record static and Rust results.

## Results and limitations

No target execution, normalization, compiled identity comparison, registration
or gate request. The tests assume stable metadata, nearest-even binary64
and ordinary returns through the intervening lookup, formatting and numeric
helpers. Stop values identify control boundaries only. Arbitrary decimal
bytes probe indexing and need not be reachable from the upstream leaf.
The wire decoder, alternate consumer, ownership and persistence remain open.
Next resolve 0x64e1890 and the +0x20 floating input's narrowing at 0x2a80fa7.
