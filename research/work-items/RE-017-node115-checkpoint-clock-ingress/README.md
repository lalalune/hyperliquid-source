# RE-017 #115 checkpoint clock text ingress

The [positional Context adapter](https://github.com/lalalune/hyperliquid-source/pull/7536) obtains two exact checkpoint clock strings and leaves native word construction open. The existing [checkpoint clock crate](../RE-009-node115-render-checkpoint-clock/README.md) implements the reverse conversion. This patch gives the crate a text-to-words entry and stages both clocks into a decoded restore fixture in the observed order.

The [MessagePack clock path](../RE-009-node115-msgpack-clock-text-path/README.md) and [JSON clock path](../RE-009-node115-json-time-format-items/README.md) converge on the same constructor. The [constructor analysis](../RE-009-node115-time-component-projection/README.md) separates the packed date, seconds of day and nanosecond words. `parse_checkpoint_clock` uses the existing target-validated CE-day constructor for the date. It accepts the selected positive four-digit Gregorian year, uppercase `T`, and optional ASCII decimal fraction with nanosecond precision. The second-60 arm retains second 59 and adds one billion nanoseconds, as in the selected native arithmetic. This does not validate an actual leap-second occurrence.

`stage_decoded_clock_pair` uses a caller-pinned `0x27a8`-byte fixture and checks its height at `+0x28`. It validates both clock strings before writing their three little-endian dwords to `+0x60` and `+0x6c`. No other bytes change. [The positional clock evidence](../RE-009-node115-positional-context-clock-pair/README.md) and [compact assembler](https://github.com/lalalune/hyperliquid-source/pull/7375) establish the selected transfer into the compact state.

```sh
python3 -B research/work-items/RE-009-node115-msgpack-clock-text-path/verify.py
python3 -B research/work-items/RE-009-node115-time-component-projection/verify.py
python3 -B research/work-items/RE-009-node115-positional-context-clock-pair/verify.py
python3 -B research/work-items/RE-009-node115-render-checkpoint-clock/verify.py
cargo test --offline --locked --manifest-path src/node115-checkpoint-clock-text/Cargo.toml
```

The log includes native static controls, Rust regression tests, and a composition from the exact two positional MessagePack texts through the Rust stager and compact assembly. The selected text syntax, source provenance and synthetic output support a bounded fixture transition. Full native calendar parser acceptance, historical clock values, and checkpoint/replay root parity remain open. No captured instructions are executed.

## Fractional seconds longer than nine digits

Target Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. On base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`, the checkpoint reader rejected `2016-12-31T23:59:05.0123456780`. The tenth digit is valid on the selected native path. The staged fractional word is 12,345,678 ns.

The [format-item analysis](../RE-009-node115-json-time-format-items/README.md) identifies the shared item array. Its fractional item at `0x64057e8` has tag 5 and kind 10. Subtracting four selects the table entry for `0x1620d47`. The dot branch calls through `0x64e1b18` to the variable-width scanner `0x1624bc0..0x1624e7b`. The first nine digits contribute to the accumulator. At `0x1624d51` the significant width is nine. At `0x1624d88` the table supplies a scale of one for that width. The subsequent loop at `0x1624db0..0x1624e46` advances past further ASCII digits. Its output at `0x1624e4c` is the remaining string pointer and length followed by the scaled value. The [scanner reconstruction](../foundation-chrono-parse-internal-115/README.md) and [multiplier-table evidence](../RE-002-node115-chrono-fractional-second-scaling/README.md) supply the underlying library contracts.

The Rust stager now consumes the entire digit suffix and retains the first nine digits without rounding. Under the existing second-60 rule this also preserves the one-billion nanosecond offset. The regression stages both clocks, checks the actual little-endian destination bytes and checks that a rejected second field leaves the fixture intact. This result applies to otherwise supported clock spellings ending in the fraction. The full Chrono whitespace and calendar grammar is outside this comparison.

Run from the repository root:

```sh
python3 -B research/work-items/RE-017-node115-checkpoint-clock-ingress/verify_fraction.py
cargo test --offline --locked --manifest-path src/node115-checkpoint-clock-text/Cargo.toml
cargo run --locked --offline --manifest-path research/work-items/RE-017-node115-checkpoint-clock-ingress/fraction-oracle/Cargo.toml
```

The final command uses the locked public Chrono 0.4.45 crate as an independent reference and requires those crates in the local Cargo cache. It compares 192 pairs of second-of-day and nanosecond values across fractional widths 1–32, three decimal patterns and ordinary and leap seconds. Chrono is a dependency of the evidence harness only. The target verifier reads the captured ELF as data.
