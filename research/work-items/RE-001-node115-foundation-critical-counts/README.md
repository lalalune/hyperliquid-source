# RE-001 | Critical-message counts by site and calendar hour

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus local work.
The [tracking scope](../RE-001-node115-foundation-lazy-count) supplies
the three references passed to the operation at `0x1545390`.

## What the count measures

The call at `0x150b34a` reads a [calendar timestamp](../RE-012-time-producer-115)
through `0x64e0990`. The caller makes a 20-byte copy from its location
argument and a 12-byte copy from that timestamp. The operation locks
the byte at +72, initializes the 32-byte table at +80 if absent and
reads the [hour](../RE-001-node115-foundation-hour) at `0x1545402`.

A row spans 48 bytes. Taking its end as offset zero, the pointer
and length at -48 and -40 are compared by length and bcmp. The
comparison at `0x154561f` checks the 32-bit line at -32 and
`0x1545654` checks the hour byte at -24. The growth call through
`0x64e0f60` resolves to `0x15585c0`. Its in-place path selects a
48-byte stride, no destructor and callback `0x155b700`. That callback
independently reproduces the file hash followed by the line and hour.

The day word at timestamp +0 is compared to the value at -16.
At `0x15456cd` **any** difference selects replacement with today's
input date and count one, including a backwards date change. Otherwise
the increment at `0x15456d8` selects all ones on wrap. A fresh entry
starts at zero before this update. The final store at `0x15457c6`
precedes unlock. The returned count participates in the caller's
unsigned threshold check. This is separate from the monotonic,
power-of-two [diagnostic counter](../RE-001-node115-foundation-occurrences).

The [implementation](../../../src/node115-base/src/crit_msg.rs)
takes explicit site, timestamp and mutable table state. Tests cover
hour boundaries, revisiting earlier hours and dates, independent files
and lines, and saturation. No global dispatch, message or network IO
is implemented here.

## Match boundaries

The [build](build.sh) substitutes the observed Fx hasher for the
production default and forces the counter inline. The [driver](driver.rs)
models the observed mutex offset and retains reserve paths to expose
the shared callback. Its initializer at `0x1511b10` matches 25 bytes
after binding the two loads to halves of the same constant. The
[verifier](verify.py) follows its pointer to sixteen empty controls.
The sysroot HashMap callback matches 418 raw bytes, with no masks.
It receives dependency credit. The two parent comparisons remain
unequal, 1,352 versus 1,377 and 1,342 versus 1,431. Both are preserved
in [records](records.json) and excluded from credit. The production
hasher, lock representation and original source types remain uncertain.

Rebuilding the base crate changed only the local LLVM suffix of an
accumulator helper in two places in that packet's records. Both builds
gave the same updated records and identical raw code. The accumulator
replays below use the new symbol spelling.

## Reproduce

From the root with rustc 1.95.0 and the existing dependency caches, run

```bash
stem=research/work-items/RE-001-node115-foundation
p=$stem-critical-counts
for i in a b; do
    w="$PWD/work/critical-$i"
    CARGO_TARGET_DIR="$w/rate" cargo +1.95.0 build --manifest-path "$stem-occurrences/Cargo.toml" --release --offline --locked
    CARGO_TARGET_DIR="$w/maps" cargo +1.95.0 rustc --bin map-probe --manifest-path "$stem-map-helpers/Cargo.toml" --release --offline --locked -- --emit=obj,link -C save-temps
    bash "$p/build.sh" "$w/count" "$w/rate/release/deps" "$w/maps/release/deps"
    python3 -B "$p/verify.py" "$w/count"
    bash "$stem-accumulator/build.sh" "$w/maps/release/deps" "$w/acc"
    python3 -B "$stem-accumulator/verify.py" "$w/acc"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --features tokio-supervision
```

See [object bytes](rebuilt.hex) and [offline output](validation.txt).
No captured node execution or component-wide equivalence is claimed.
