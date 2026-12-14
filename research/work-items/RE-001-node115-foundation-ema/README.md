# RE-001 Foundation moving average on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The [sample update](../RE-012-exponential-sample-update-115/README.md) described the factor calculation. The [row projection](../RE-008-node115-latency-ema-projection/README.md) established a reader. This packet connects the timestamp gates, update and both quotient paths to the [Rust tracker](../../../src/node115-base/src/guards/ema.rs).

## What changed

The previous fixed-factor model accepted a caller-supplied weight and panicked on an empty tracker. In the reconstructed interface the constructor receives the time scale in seconds. The second argument of `update` is now a Chrono timestamp. `TimedEma::observe` applies the surrounding gates. Empty `value()` returns positive zero. The optional `try_value()` remains a convenience for callers distinguishing no data. No external crate in this checkout calls the old interface.

## Evidence

- Calls at `0x514fa60`, `0x514ff68`, `0x57d51a8` and `0x57d532f` reach the 846-byte function at `0x5a72580`. The latter two pass a record pointer advanced by 16 bytes. The following offsets are relative to that argument.
- The timestamp must exceed the supplied cutoff and the timestamp at +52 plus 30 seconds. The second bound uses Chrono checked addition, with maximum timestamp on overflow. The final word comparisons at `0x5a725b4` and `0x5a726b3` use unsigned above. With a stored time at +40, `0x5a726e4` admits equality. Rejection skips both timestamp stores.
- The separate clock at +24 gives weight 1 when absent. Otherwise the linked signed duration is converted to whole seconds plus signed fractional nanoseconds divided by a billion. Negative values clamp to zero. The division at `0x5a72777` uses the scale at +16. Slot `0x64e0fc8` imports exp. The sign and magnitude tests on the saved quotient select exp of its negation for finite nonnegative values including signed zero. Negative nonzero and nonfinite quotients select 1. A finite quotient large enough for exponential underflow can therefore behave differently from positive infinity.
- The assertion at `base/src/ema_tracker.rs:41:13` bounds the factor by one. On success the function writes +24, multiplies the old numerator and denominator by the factor, then passes sample, elapsed weight and scaled numerator to `0x63f0210`. Its dispatch slot leads to `0x63f06a0` and two hardware leaves with scalar fused multiply-add. The denominator adds elapsed weight separately. The final store writes +40.
- The ordered-zero branches at `0x5a328de` and `0x5a302a3` bypass division and the assertion at `base/src/ema_tracker.rs:58:13`. A negative or unordered denominator fails the assertion. Downstream sanitization is separate from the quotient.

[Tests](../../../src/node115-base/tests/ema.rs) cover time overflow, equality, reversal, fractional weight, nonfinite inputs and cancellation that distinguishes fused arithmetic. [Records](records.json) include the full instructions, the rebuilt update and the three linked Chrono comparisons. Both builds reproduce all 1,321 bytes of those three previously registered helpers outside the relocation fields. The new update is 799 bytes versus 846. Its calendar fallback and factor selection compile differently. No new byte credit. The empty constructor and interface names are inferred. This evidence does not establish all initial states, caller ownership, the software FMA fallback, exact libm rounding or the complete component.

## Offline reproduction

Rust 1.95.0, Capstone 5.0.7. The independently authored code is MIT. The vendored Chrono license is unchanged. Use the locked [helper](../RE-001-node115-foundation-map-helpers/Cargo.toml) builds from the [promotion replay](../RE-001-node115-foundation-map-promotion/README.md). The driver retains a function pointer and is only compiled. Only reconstructed tests execute. See [log](validation.txt).

```sh
packet=research/work-items/RE-001-node115-foundation-ema
for build in c d; do
    d=work/foundation-wave20-integrated/helpers-$build/release/deps
    out=work/foundation-wave20-integrated/ema-$build
    mkdir -p "$out"
    rustc +1.95.0 --crate-name emaprobe --edition 2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=1 -C lto=thin -C save-temps --out-dir "$out" \
        -L "dependency=$d" --extern "chrono=$(echo "$d"/libchrono-*.rlib)" "$packet/main.rs"
    python3 "$packet/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```
