# RE-004 #3908 · When can the dust value test reject a sub-lot balance?

Assets lead, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main `3a2ab957b183a2955a8848616ff36a956d078d9c`.
The inventory lists the selector as probable assets via spot_meta.rs:1206.
The caller packet RE-004-i3908-spot-dust-caller already demonstrates one
overflow reversal and the call from 0x3915323. This extends that example
to the exact rejection interval for every valid scale and positive midpoint.

## Observations

All coordinates are ELF VAs. check.py reads the two FDE ranges and hashes
both complete bodies. comparison.log includes the focused disassembly.
At 0x38da4af the selector requires positive sides, computes the floor
midpoint p by AND plus half XOR and calls 0x434f660 at 0x38da4f4.
For a validated nonzero token let F = 10^(wei decimals − size decimals)
with exponent 0 through 19, A = total, and U = 2^64. The helper multiplies
A by p at 0x434f698. Below U it divides by F. On overflow 0x434f74f
divides A by F first and 0x434f779 multiplies again with success in AL.
The selector requires success. Its checks at 0x38da7af require 0 < A < F
and value <= L. The sum with hold must neither wrap nor exceed A,
equivalent to hold zero. Passing reaches insertion at 0x38da807.

## Derived result

Within that sub-lot domain the fallback always succeeds with zero.
The direct quotient exceeds L exactly when A p >= (L+1) F. Thus the
only rejected positive sub-lot amounts satisfy

    ceil((L+1) F / p) <= A < min(F, ceil(U / p)).

band.rs caps both endpoints at the upper bound for an empty interval.
It uses u128 for the bounds only. Whenever (L+1) F >= U the interval
is empty for every p. For every smaller supported positive exponent,
check.py exhibits a rejection at A = F−1 and the first p reaching the
lower product bound, checking that the product still fits. At exponent
zero there is no positive sub-lot amount.

| Limit L | First positive exponent with no value rejection for any midpoint |
|---:|---:|
| 100,000,000 | 12 |
| 1,000,000,000 | 11 |
| 100,000,000,000 | 9 |

At each preceding exponent, p = 2^62 rejects exactly A = 3.
A = 4 reaches U exactly and passes. A widened multiply followed by
division rejects 4. Other controls distinguish a strict value limit at
equality and a wrapping hold sum with hold U−1.

## Offline replay

From the repository root with Python 3.12.14, pyelftools 0.33, Capstone
5.0.7 and installed rustup toolchain 1.95.0 (LLVM 22.1.2, tested on
aarch64-apple-darwin). Only the independently authored MIT Rust arithmetic
test runs, built in a temporary directory with rustc --edition=2021 -O.

```sh
P=research/work-items/RE-004-i3908-115-38d9ee0
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
python3 -I "$P/check.py" | diff -u "$P/comparison.log" -
```

Two builds produced identical logs. The prior lines authenticate the
four retained filter bodies and report the original proof.json failures
without rebuilding them. The new comparison found 0 differences in 17,991
distinct inputs between the forward Python arithmetic and Rust interval
test. The two hashes after the count cover generated stdin and stdout.
Only 14 rows also check prior target-derived expectations from the
RE-008-node115-begin-block-spot-dust-select TSV, with limits supplied
from fixture context. Other rows are synthetic boundary tests.

No arbitrary metadata validity, reachability of large scales in live
state, clock selection, book traversal or full selector equivalence is
claimed. No byte masks, window credit or gate changes. The 2,816-byte
selector remains unmatched. Next compare the call form at 0x38da4f4
with the 10-unit candidate's indirect call at +0x5fd.
