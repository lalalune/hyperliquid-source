# Checkpoint civil-number widths and whitespace

Node #115, Linux x86-64. SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. On base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`, `parse_checkpoint_clock("2024-2-9T3:4:5")` fails because the parser indexes a fixed 19-byte prefix. That rejects a clock before the decoded checkpoint staging function can write it.

The [item-array packet](../RE-009-node115-json-time-format-items/README.md) identifies the 18 entries used by the JSON adapter. The MessagePack adapter at 0x472e750 loads the same range and calls the same interpreter. Both check for successful, complete consumption. The item-kind jump table gives month, day, hour, minute and second the same initial width of two. Each handler selects its own field setter and reaches 0x1621051. The scan trims leading whitespace, requires an ASCII digit, accumulates until the first non-digit or the width limit, and leaves the next byte for the next item. Empty Space items trim before the separator literals. No Space item separates seconds from the optional fraction, so whitespace before a dot leaves unconsumed text. The [interpreter evidence](../foundation-chrono-parse-internal-115/README.md) covers the individual setters.

The source parser now passes the remaining text between fields. Existing unsigned four-digit year, fraction precision and date validity rules apply. [#7992](https://github.com/lalalune/hyperliquid-source/pull/7992) extends year parsing and [#8016](https://github.com/lalalune/hyperliquid-source/pull/8016) extends fraction precision. Both touch the same function. This question concerns the five intervening numeric items and the position of whitespace. Full checkpoint restoration is outside this result.

Run from the repository root with Python, Capstone 5.0.7 and Rust 1.95:

```sh
python3 -B research/work-items/RE-009-checkpoint-civil-number-widths/verify.py
python3 -B research/work-items/RE-009-node115-json-time-format-items/verify.py
cargo test --locked --offline --manifest-path src/node115-checkpoint-clock-text/Cargo.toml
```

[reference.rs](reference.rs) checks all 32 choices of zero padding across the five civil fields, four whitespace choices, and ordinary and leap-second examples with six fraction/endings. To reproduce, place it at src/main.rs in a temporary Cargo package with chrono 0.4.45 (default features disabled) and a path dependency on this checkout's node115-checkpoint-clock-text, then run `cargo run --offline`. It compares calendar date, second, nanosecond and rejection, including the negative examples. [Captured output](offline-log.txt) records both revisions. No captured node runs.
