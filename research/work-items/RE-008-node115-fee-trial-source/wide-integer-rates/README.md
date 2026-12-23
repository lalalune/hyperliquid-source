# RE-004 #3913 signed integer trial rates beyond 17 bytes

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 440ee96ffbb1aede7507657cac83669ffecafd4c. Independent implementation
in src/node115-fee-trial/lib.rs with tests/contract.rs and existing lock.

## Evidence

Change types: non-ui

Proof of change: before.txt shows both new tests failing with base lib.rs
(using short_decimal for the direct test before rate_decimal existed).
A 100-byte padded one previously blocked field zero. Now the fourth
field can select 0x158, a template miss yields 0x14a and a matching
template writes the signed request with status 0x1a2.

Runtime logs: static.txt contains ELF VAs, complete FDE bytes and digest,
21 instruction mutation controls and four RELATIVE call checks. The cap
at 36a5551 precedes 43099f0. Parser 5c44210 selects long at 18 bytes.
Unsigned/plus and minus paths enter 5c42b60 and 5c42640. When another
byte remains and the coefficient exceeds 0x1999999999999899 they pass
that byte to 5c42ce0 or 5c42db0. Each wide fold carries into the upper
word and rejects bits above bit 95 at 5c42d14 or 5c42de4. Underscores
skip a byte after digits. The signed finish sets the sign only for a
nonzero coefficient. Tag 6 reaches the 0x1a2 result. Inference: one
bounded u128 fold suffices, with overflow left outside the exact subset.
The fallback at 4309a48 is unresolved, so None implies no native status.

Test results: after.txt records ten passing debug and release tests,
including ties at 2^64 + 2048, the adjacent integer, 96-bit maximum,
overflow and a signed zero. Formatting and Clippy passed. Initial make
verify failed on unrelated src/node115-agent-erase-state/nonce.rs.

## Implementation and comparison

Scale zero selects 5c44b7a. The native signed conversion at 5c44b97
uses slot 64e1888. The release contract executable's rate_decimal uses
the same compiler helper for positive magnitude before sign application.
Its __floattidf symbol matches 63f0160..63f0208 raw 168/168 with zero
masks. Each of 168 one-bit mutations fails. This corroborates the
compiler dependency only. No additional registry credit or gate requested.
No first-party body, whole ELF, runtime or fallback equivalence claim.
Next trace fractional scale limits and quotient rounding.

## Reproduce

From root with Python 3, Capstone 5.0.7, GNU nm and rustc 1.95.0.
Use this revision for source VAs. Link layout may change across builds.

~~~sh
d=research/work-items/RE-008-node115-fee-trial-source
p=$d/wide-integer-rates
c=src/node115-fee-trial
python3 $d/verify.py | diff - $d/verification.json
(cd $c && cargo fmt -- --check && cargo clippy --offline --locked --all-targets -- -D warnings && cargo test --offline --locked && cargo test --offline --locked --release)
python3 $p/replay.py $(find $c/target/release/deps -name 'contract-*' -executable | head -1) | diff - $p/static.txt
sha256sum -c $p/MANIFEST.sha256
~~~

For the negative baseline run cargo test --offline --locked --test contract
wide_integer inside the crate with the base parser and test substitution
above. Only locally built Rust tests executed. No captured code executed.
