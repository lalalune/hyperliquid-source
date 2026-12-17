# RE-001 #3906 foundation 04 — raw decimal divisor paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 0c37eee98081b1c3fe9656bb2b119c95d334ada4. Which raw scales
reach the unsigned conversion, and what denominator does it convert?

## Previous scope and change

The dependency-free no_std library computes unsigned conversion bits. Its
std input_only_driver accepts complete hex words. Existing unit vectors and
adversarial tests cover rounding. RE-004-node115-u128-binary64 and
RE-002-node115-u128-f64-source already qualify the 132-byte leaf.
RE-017-node115-digest-decimal-divisor describes valid scales and the bit-5
block. RE-017-node115-decimal96-source guards out scales above 28.
The new independently authored MIT decimal_divisor.rs imports binary64_bits
and classifies all 256 raw scales, including the ten additional successful
divisors. Cargo integration tests include it by path. An initial lib.rs edit
failed make verify because RE-004 pins that source. It was restored unchanged.
The module is separate from the pinned public API.

## Observations at ELF virtual addresses

offline.log includes unmasked instruction bytes, FDE ranges and RELATIVE
edges. The verifier decodes pcrel sdata4 FDEs directly using the common CIE,
then follows direct branches and fallthrough within each range with Capstone
x86-64 Intel syntax. Calls are opaque with possible fallthrough. The last
calls in the caller and overflow helper end at their FDE limits.

* At 0x5c44b40 the first dword supplies bits 16–23. Zero takes the signed
  path. For bits 0–4, each selected factor multiplies the low limb. Before
  the final such multiply the accumulated power is at most 10^15. Tests
  for remaining bits send completed products to 0x5c44ccf.
* Of the remaining cases, 96 lack bit 5 and branch at 0x5c44c5f. With bit
  5 set, the two immediates form 10^32. A nonzero incoming high limb
  already implies overflow. Otherwise the low limb times the factor's high
  limb must fit and adding the upper half of the low product must avoid
  carry. 100 cases branch at 0x5c44cb4, first at 39. Another 21 with
  higher scale bits branch at 0x5c44cc9. All three edges reach 0x5c44dd0
  and the call through 0x64df870 to 0x1681dc0, referencing the multiply
  overflow text at 0x46eaf9.
* On success R14 and R15 preserve low and high across quotient and
  remainder conversion. 0x5c44d2b and 0x5c44d2e pass them in RDI and RSI.
  0x5c44d31 calls through 0x64e61e8 to 0x63f00d0. DIVSD at 0x5c44d3d
  uses the returned XMM0 as denominator.

## Interpretation and limits

The static branch equations in verify.py use decoded factors and masks.
The resulting successful products for 1–38 agree with checked integer
powers. CPython integer-to-double rounding supplies independent expected
bits under the prior leaf proof. Scale 23 is a halfway case. Both Rust
optimization levels match 256/256. Flipping bit zero of the high factor
in a private copy changes exactly scales 32–38 after re-decoding.
No captured execution, no claim about invalid scale admission, panic
delivery, complete decimal results or new compiler identity. Normal
intervening returns are assumed. The catalogue already lists
node115-ovf-vendor-5c44b40 and node115-u128-binary64. No new byte window
or gate. A next step is tracing which upstream constructors constrain scale.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Rust 1.95.0. Run from the checkout root.

```sh
make doctor
make verify
CARGO_TARGET_DIR=$PWD/work/04target cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-u128-binary64/Cargo.toml
P=research/work-items/RE-001-node115-part-foundation-04-proof
python3 -B "$P/verify.py" > work/04replay
cmp "$P/offline.log" work/04replay
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Four Cargo tests pass including raw scale boundaries and
unrelated flag bits. The verifier builds the actual library and module at
opt-level 0 and 3, comparing 512 rows overall.

Runtime logs: [Static analysis and Rust comparisons](offline.log).
