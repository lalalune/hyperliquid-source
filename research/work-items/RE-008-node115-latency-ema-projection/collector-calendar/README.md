# RE-001 #3906 Foundation utilities — packed days through the collector

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 32fc0823a48cc10beaaee218bdd9114e7215bc4d. The integrated
foundation build could not resolve the default JSON collector under
its committed lock. [before.log](before.log) records the failure of
cargo test --offline --locked --manifest-path src/node115-base/Cargo.toml
before compilation. Regenerating that lock with cargo generate-lockfile
--offline --manifest-path src/node115-base/Cargo.toml adds only the
existing local checkpoint-clock-text and zmij packages and their edges.

## Evidence

Change types: non-ui

Proof of change: src/node115-base/tests/collector_calendar.rs joins
split_unix_day_seconds with Rows::json_line in a synthetic test.
[offline.log](offline.log) includes the ELF VA 0x15027d0..0x15028e1
[metadata FDE](../../RE-001-node115-foundation-modified-time/README.md)
with the nanosecond and high-word guards and day split. The file path
zeros fractions. This test explicitly supplies fractions independently.
No claim that the collector reads file timestamps.

The replay verifies [target punctuation and format inputs](../collector-json/README.md)
including the call at 0x50e8a35, callback reference at 0x4fcd8b0 and
0x54 separator at 0x57a6f34 between the Chrono Debug calls. The new
oracle uses vendored Chrono 0.4.38 UTC conversion and Debug formatting
directly, independent of the packed conversion and text implementation.

## Reproduce

Test results: From repository root with Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7 and binutils 2.42

~~~sh
d=research/work-items/RE-008-node115-latency-ema-projection/collector-calendar
bash "$d/replay.sh" | diff - "$d/offline.log"
~~~

Runtime logs: [offline.log](offline.log) captures stdout without test
timings. Debug and release each passed two new and six existing tests.
The existing bucket overflow test catches an expected panic. Compiler
warnings from vendored code remain. Each profile compares 198,844
empty-row frames, four per UTC day including the partial last day
through u32::MAX, at whole, milli, micro and nanosecond precision.
Controls cover changed ordinal, invalid seconds, excess fraction and
second overflow. No captured execution, exhaustive within-day claim,
new window or gate. Next compare the collector's own timestamp producer
and its fractional field loads.
