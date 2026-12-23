# RE-004 #3913 finite fractional fallback and trial selection

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9a7b8be79a53f5897ac9190fcf3616144a2a084b. Independent MIT Rust
src/node115-fee-trial/{lib.rs,tests/contract.rs}, unchanged Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: before.txt runs the new fractional_fallback tests with
the base library. Both halted at UnsupportedString. After conversion,
1e-3 permits a later length failure. For 1.2345678901234567e-1 the
direct binary64 template fails with 0x14a, the rounded one selects
0x1a2 and a 50% discount yields active bits 3faf9add3746f661.

Runtime logs: static.txt records complete FDE bytes and selected ELF
VAs with last-byte corruption checks. See ../integral-fallback for
trial links, the integer shortcut and exponent dispatch. For finite
nonintegral values 4309ac0 yields exponent minus 1075, or -1074 at
4309ae1 without the hidden bit for subnormals. Both precision flags
are one at the direct call from 4309b04 to 5c43c60.

Inference: for each remaining division by two, 5c43d5a halves even
coefficients. Odd coefficients multiply by five and retain a scale
digit unless the high carry at 5c43d9f forces a truncating shift.
The three words bound each product below 2^99. At 5c43e31 scale
above 28 triggers repeated division by ten. A zero quotient exits
at 5c43f24 before considering the remainder. Otherwise residues
at least five round up after each division. Thus 9e-29 gives zero
but 9.9e-29 survives as one unit at scale 28. The selected precision
loop at 5c43f9e continues while scale remains and coefficient is
at least 2^52. The rotated modular product at 5c44187 tests exact
divisibility by ten for stripping trailing zeros. Sign and scale pack
at 5c441af. Shared decimal_value projects the result via 5c44b40
as in ../fractional-rates. Scale zero converts signed integer zero
to positive zero. The public exact decimal subset stays separate.

Test results: after.txt records fmt, Clippy and 18 passing tests per
build, including 16 vectors across all four positions. rebuild.txt
shows identical release test executables. sweep.txt compares the
action against a reduced rational Python projection using the earlier
power oracle. All 8598 synthetic nonintegral values selected the
expected template and stored the expected bits. A one-bit corruption
of the first expected result failed. No target runtime comparison.
core.txt replays the original single-call layout, four existing core
matches outside disp32 masks and three remaining extent mismatches.
No new registration or full gate. UnsupportedString remains in the
public enum for compatibility. Native grammar completeness, exact
slow parsing, allocation failure and whole action identity remain open.
Next compare the parser's decimal sequence shift/table callees.

## Reproduce

From the repository root on Linux x86-64 with the pinned artifact and
the tool versions in after.txt and static.txt. Only independently built
source tests ran. No captured execution or network inputs.

~~~sh
p=research/work-items/RE-008-node115-fee-trial-source
c=src/node115-fee-trial
d=$p/fractional-fallback
(cd $c && cargo fmt -- --check && cargo clippy --offline --locked --all-targets -- -D warnings && cargo test --offline --locked && cargo test --release --offline --locked && cargo test --release --offline --locked --target-dir ../../work/i3913/fractional-fallback)
python3 $p/verify.py | diff - $p/verification.json
bin=$(find $c/target/release/deps -name 'contract-*' -executable | head -1)
python3 $d/replay.py | diff - $d/static.txt
python3 $p/fallback-status/replay.py "$bin" | diff - $d/core.txt
for t in wide-integer-rates fractional-rates; do python3 $p/$t/replay.py "$bin" >/dev/null || exit 1; done
bash $d/sweep.sh | diff - $d/sweep.txt
sha256sum -c $d/rebuild.txt
sha256sum -c $p/MANIFEST.sha256
sha256sum -c $d/MANIFEST.sha256
~~~
