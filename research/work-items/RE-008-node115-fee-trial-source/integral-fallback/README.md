# RE-004 #3913 integral trial fallback

Fees, Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c680819d56096beed46d273604c9df34ca92613b. Independent MIT Rust in
src/node115-fee-trial/{lib.rs,tests/contract.rs}, unchanged Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: before.txt runs the new integral_fallback tests against
the base library. Both stopped at UnsupportedString. counterexample.txt
keeps the failed strict bound experiment (replace <= with < in start).
Both signs of the threshold now reach 0x1a2 for matching templates.
The successor fails with 0xb0 before later field length or template checks.

Runtime logs: static.txt contains raw complete FDE bytes, ELF VAs,
RELATIVE calls and instruction mutation negatives. Short exponent input
leaves 5c42950 or 5c42c40 via separator checks to 5c43970. See also
../fallback-status for tag zero, ../wide-integer-rates for limb overflow.
43099f0 retries the original string through 16876b0. Signed zero takes
4309b1f with twelve zero coefficient bytes. 5c44b7a converts the signed
integer so both zeros return positive zero. Normal inputs restore bit 52
and subtract 1075 from the biased exponent. 4309b04 calls 5c43c60.

Inference: negative exponents of integral values consume only even shifts
at 5c43d5a. Positive exponents double until bit 95 is set. Each further
step with that bit set divides by five, retaining a decimal power restored
by checked multiplication by ten at 5c43de0. At 2^96 this yields
floor(2^95 / 5) * 10 = 2^96 - 6, rounding back to the limit. The next
binary64 is larger by 2^44. Truncation cannot bridge that gap. Each
division loses less than five units from at least 2^95, even 971 such
relative losses sum to less than 2^-82. A carry exits via 5c43f15 with
tag zero and selects 4309b19. The bound applies only after native parsing.
The independent loop checks 3991 integral cases against the shortcut.

Test results: after.txt records 16/16 debug and both release runs,
format and Clippy. rebuild.txt contains identical executable hashes.
core.py is the prior fallback replay adapted for four unrolled Rust
calls. core.txt repeats the four Rust core matches with only listed
disp32 masks and preserves three extent mismatches. No new registration,
whole function identity or gate. Next resolve nonintegral rounding.

## Reproduce

From the repository root on Linux x86-64 with the pinned artifact and
the tool versions in after.txt and static.txt. Only independently built
source tests ran. No captured execution or network inputs.

~~~sh
p=research/work-items/RE-008-node115-fee-trial-source
c=src/node115-fee-trial
d=$p/integral-fallback
(cd $c && cargo fmt -- --check && cargo clippy --offline --locked --all-targets -- -D warnings && cargo test --offline --locked && cargo test --release --offline --locked && cargo test --release --offline --locked --target-dir ../../work/i3913/integral-fallback)
python3 $p/verify.py | diff - $p/verification.json
bin=$(find $c/target/release/deps -name 'contract-*' -executable | head -1)
python3 $d/replay.py | diff - $d/static.txt
python3 $d/core.py "$bin" | diff - $d/core.txt
for t in wide-integer-rates fractional-rates; do python3 $p/$t/replay.py "$bin" >/dev/null || exit 1; done
sha256sum -c $d/rebuild.txt
sha256sum -c $p/MANIFEST.sha256
sha256sum -c $d/MANIFEST.sha256
~~~
