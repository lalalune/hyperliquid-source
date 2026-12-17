# RE-004 #3908 — what accompanies the indexed key and batch scalars?

Assets, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c1b791b530a543ca7899662b9eb6190b2e457065. Independent MIT Rust
in src/node115-spot-scalar-conversions/src/indexed.rs.

## Reproduce

From root run
`bash research/work-items/RE-004-node115-spot-amount-batch-handoff/batch-output/replay.sh`.
See offline.log for versions, compiler inputs, Cargo.lock, output hashes,
sections, FDEs and selected bytes. Default linker and Rust edition 2024.
Static ELF reads and independent Rust only.

## Evidence

Change types: non-ui
Proof of change: before.log lists the separate entry points. batch_output
now assembles the indexed key before decimal conversion, and models
the remaining output fields through +118 inclusive.
Runtime logs: offline.log and before.log, including unrelated base checks.
Test results: 9696/9696 per opt 0 and 3 on the 55-byte tail. Also checks
the key, first price, amount, skipped route and lookup before decimal errors.

ELF VAs, text offset VA minus 4096. All three FDEs decoded completely.
At 0x2d36879 R12 gets argument three +128. At 0x2d368f0 R13 loads
its +104 pointer. Three dwords from R13+96..108 are saved at
0x2d36a3c before conversion. The branch to 0x2d36d3d performs a signed
shift by 13, extracts bits 4..12 separately, then adjusts nonpositive
years with multiples of 400 and -146097 days. Multiplication by
1461 and SAR 2 combine ordinary years and fourth-year corrections.
The century quotient and quarter of it remove and restore leap days.
Subtracting 719163 maps year 1970 ordinal 1 to day zero. This supports
the packed calendar interpretation. The second word adds unsigned
seconds. The third uses a reciprocal multiply and shift 50 to truncate
nanoseconds to milliseconds. CMOVG clamps the total at zero.

The result reaches argument +56 via 0x2d36e27, then output +88 through
0x2a80d25 and 0x2a81064. The next twenty bytes come from R12.
See ../dual-divisor-consumer for the overlapping copies that map
record +56..59 to argument +48..51. The producer at 0x22e528f
writes zero to the first of those three bytes. Output +116..119
takes them in order 2,0,1. XORPS at 0x2a81044 clears the sixteen
bytes immediately before the interval.

## Implementation and comparison

Rust uses Euclidean division on signed years. The static oracle retains
decoded reciprocal multipliers, shifts and stack displacements. Fixtures
cover year extremes, ordinal boundaries, submillisecond transitions,
raw u32 extremes, arbitrary flag bytes and seeded random words. The
initial harness skipped the interval at +80. The final comparison
includes it with a 120-second input. Rounding instead of truncating
changes 2794 positive results. Leaving flags in input order changes 9695.
Prior indexed, singleton, interval and scalar checks run transitively.

## Results and limitations

No masks, compiled identity measurement, registration or gate. The Rust
value projection assumes successful allocation, valid snapshots and
stable metadata. Synthetic inputs include unreachable dates and flags.
Flag meanings, string ownership, padding, alternate routes and downstream
storage remain open. Next follow the output at rsp+144 after 0x2d36e42
to determine which fields survive the next copy.
