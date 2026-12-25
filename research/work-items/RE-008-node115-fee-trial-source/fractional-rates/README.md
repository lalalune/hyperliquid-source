# RE-004 #3913 long fractional trial rates

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b4cf4bb4c4a4c313c975b2c1978c541a0d0df861. Independent Rust in
src/node115-fee-trial/lib.rs and tests/contract.rs, existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: before.txt records the two new tests with the base
library. A 100-byte fraction stopped admission at field zero. The
new implementation reaches field three's 0x158 and writes the requested
rates for the accepted template (0x1a2). The short API stays bounded.

Runtime logs: static.txt records complete FDE ranges in ELF VAs, raw
bytes, RELATIVE slots, selected instructions and 39 mutation controls.
The 36a5540 converter calls 43099f0 then 5c44b40. As established in
../wide-integer-rates, 5c44210 dispatches long at 18 bytes. Positive
and negative point continuations enter 5c42710 and 5c429f0, including
direct leading points. 5c43c00 and 5c43a00 consume separators through
5c436e0 and 5c43730. The narrow loops test remaining input before
comparing the incremented scale with 27. A further byte after digit
28 yields tag 3 even for an underscore. Wide continuations 5c42f90
and 5c42ea0 check bit 96 and compare the prior scale with 27 when
input remains. Tag 6 carries scale shifted by 16 and a separate sign
bit for negative nonzero coefficients. Other tags enter fallback,
so None makes no claim about native rejection.

Inference: the u128 fold can cover both widths within these limits.
At 5c44cea division precedes multiply/subtract for the remainder.
The signed helper converts the positive remainder and quotient,
the unsigned one converts the denominator. A zero fraction skips
rescaling. Otherwise 5c44d83 adds, 5c44d99 computes a power of ten
by squaring, and 5c44daf through 5c44db9 multiply, round and divide.
For scale through 28 only the last product can be inexact because
each earlier factor is at most 10^16. Thus converting the exact
denominator once gives the same binary64 power. 63efe40 adds the
signed predecessor of 0.5 and clears fractional bits. Positive values
at least 2^52 are integral and adding that predecessor rounds back to
the input. The final sign xor follows rounding. oracle.py separately
uses divmod and the target square/multiply order for vectors.txt.

Test results: after.txt records formatting, Clippy, debug and release
(12 passing each), including 27 signed bit checks, scale and coefficient
overflow, the upper coefficient and the 100-byte field. Only source
tests executed. No captured code ran.

## Comparison and limitations

The release contract executable's rate_decimal resolves __udivti3
(63efec0, 190 bytes), __floatuntidf (63f00d0, 132) and __floattidf
(63f0160, 168) against complete target FDEs. Raw 490/490 with no masks,
490 single-byte mutations rejected. The last 168 repeat the integer
packet. Dependency corroboration only, no new first-party registration,
full gate, two-build reproducibility or ELF identity claim. The trial
function itself, fallback and allocator/error paths remain open.
Next resolve the fallback's invalid-input status and field ordering.

## Reproduce

From repo root with rustc 1.95.0, Capstone 5.0.7 and versions in after.txt.
For before.txt run the filtered contract tests (fractional_rates) with
the base library. Source addresses depend on link layout.

~~~sh
d=research/work-items/RE-008-node115-fee-trial-source
p=$d/fractional-rates
c=src/node115-fee-trial
python3 $d/verify.py | diff - $d/verification.json
python3 $p/oracle.py | diff - $p/vectors.txt
(cd $c && cargo fmt -- --check && cargo clippy --offline --locked --all-targets -- -D warnings && cargo test --offline --locked && cargo test --offline --locked --release)
python3 $p/replay.py $(find $c/target/release/deps -name 'contract-*' -executable | head -1) | diff - $p/static.txt
sha256sum -c $d/MANIFEST.sha256
sha256sum -c $p/MANIFEST.sha256
~~~
