# RE-004 #3908 — which scales apply on the side-2 path?

Assets. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0de67b9ffdaaf58fddbb1add508a0ad54807029c. MIT Rust in
src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

From root run
`bash research/work-items/RE-004-node115-spot-amount-batch-handoff/side-two-scalars/replay.sh`.
Default linker, Rust edition 2024 at opt 0 and 3. Static reads and
independent Rust only. offline.log contains versions, input and output
hashes, Cargo.lock hash, section coordinates, FDEs, relocations and bytes.

## Evidence

Change types: non-ui
Proof of change: before.log records the prior side exclusion. The separate
batch_side_two adapter now reaches side_two_scalars on this route.
Runtime logs: before.log and offline.log.
Test results: 8312/8312 cases per build, including 417 skips, 558 pair
errors, 1301 token errors and 1739 scale errors. The prior entry replay
and transitive scalar tests also passed.

ELF VAs, text offset VA minus 4096. All listed FDEs decoded completely.
In 0x2d36860..0x2d3764c the tag 418 and side 2 path stages record
+24..64 at rsp+352 through overlapping loads. The call at 0x2d37132
passes these bytes at argument two +0. Both clock-result branches
converge at 0x2d37084. In 0x2d2e170..0x2d2e979 the first 40 bytes
survive at rsp+112. A timestamp follows, then XORPS supplies 16 zero
bytes. The direct call at 0x2d2e2d4 reaches 0x2a81550..0x2a81a68.
Output is embedded at entry +8 before the same 712-byte memcpy as
entry-append, here with marker 0x8000000000000000 at entry +128.

| Input | Output | Observed operation |
| --- | --- | --- |
| +0 | selector | unsigned bounds check and 32-byte pair stride |
| +8 and +48 | +56 and +64 | independently skip zero, else divide by 0x60d448 table using base byte +72 |
| +16 | +80 | rounded interval via 0x64e1890 and unsigned saturation |
| +24 | +0 and +8 | zero clears presence and skips price checks, else quote +73 minus base +72 indexes 0x5ed748 |
| +56 | +72 | unsigned conversion divided by 100000000 at 0x458cd0 |

## Implementation and comparison

The Rust projection uses repeated binary64 multiplication. The static
oracle reads both 256-element tables, combines unsigned 32-bit lanes,
and applies the decoded rounding and reciprocal division from the adjacent
rounded-interval packet with this converter's own addresses. Seed 3908
includes all exponents, high-bit words, nonfinite intervals, zero with
missing metadata, and underflow. Eager price checks change 1106 outcomes.
Using the base divisor at +56 changes 2458. Presence is compared separately
and absent price payload is excluded from both sides.

## Results and limitations

Field names are inferred. Direct converter fixtures vary +48 and +56
independently, while this batch caller clears both. Assumes successful
formatting, normal returns and stable metadata. No string, alternate
clock, panic, allocation, compiled identity, registration or gate claim.
Next trace the other callers supplying nonzero +48/+56 and establish
the provenance of both additional quantities.
