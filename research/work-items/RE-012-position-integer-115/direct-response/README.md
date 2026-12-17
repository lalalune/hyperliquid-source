# RE-012 #3921 direct position response from the raw prefix

Component info-api. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7ae41b46a420794fcbb7cc65a7755a33375ab823. Independent MIT
src/node115-position-integer/direct.rs joins selection, prefix, assets,
numeric and tier binding. Previously the caller had to unpack and
synchronize the individual inputs and choose between conflicting stops.

## Reproduce

Run from root with Python 3.12, Capstone and rustc on Linux x86-64
`python3 research/work-items/RE-012-position-integer-115/direct-response/check.py`
and compare stdout with offline.log. Direct edition 2021 rlibs with
-L and --extern in dependency order, unchanged Cargo.lock. Versions,
hashes and raw records are in the log. Only synthetic Rust runs.

## Evidence

The checker compares every address and instruction byte in the existing
../owner.capstone.tsv to the pinned ELF FDE [0x2c7fd80,0x2c80666)
using file offsets VA minus 4096. All 486 records agree. It checks
17 RBX destination offsets and widths, one empty and 16 normal stores.
The early size test at +16 bypasses selection and writes 2 at +0.
RCX survives in R13. Dwords +0 and +4 become tag and divisor, +8
supplies adjustment, +24 and the pair at +32 give signed tail lanes,
+48 is entry and +56 selects metadata. See ../selection, ../numeric,
../tier-binding and ../asset-copy for individual path evidence.

Direct selection at 0x2c7fed1 puts zero in stack +112 via R15 and
RBP. RSI reloads it at 0x2c7ff26. Both margin arms bypass the call
at 0x2c80135 and write zero to stack +32 at 0x2c801cc, giving absent
candidate at output +16. This constant is implicit in the direct type.
Only successful entry division needs early asset validation. The divisor
check precedes tier lookup, which precedes final name validation.
Numeric projection can finish after validation given stable inputs and
returning diagnostics. No diagnostic side effects are modeled.

## Implementation and comparison

The static oracle decodes field displacements, uses high multiply for
group selection, arbitrary precision arithmetic, target scale tables and
an explicit single threshold of six. It compares entry presence and bits,
tag, divisor, nine binary64 bit patterns, copied bytes, decimals, range
and named stops. The empty result and absent candidate are logical.
Each optimization level agrees on 18000/18000 cases including 1416
normal and 3600 empty. Eight separately compiled mutations differ.
Skipping early validation alone gives 1350 differences. Fixtures include
minimum signed size, wide division, negative mark and entry words,
mismatched groups, short assets, absent metadata and zero divisor.

## Results and limitations

This is a static comparison with synthetic snapshots. No native
pointer, padding, absent payload, allocator internals, serialized API,
grouped response or snapshot acquisition claimed. No compiled window
comparison, normalization, registry or gate request. Next resolve
grouped candidate access ordering when assets are invalid but the
scan exits before a nonzero quantity.
