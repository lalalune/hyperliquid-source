# RE-001 | Checked calendar hour

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus local work.
Static ELF analysis and offline unit tests.

## Result

The FDE at `0x1567ad0..0x1567b94` has 28 decoded calls through
`0x64e0f58` in 11 distinct FDEs. The first three callers are in
`0x1545390`, `0x1546000` and `0x1546570`. The verifier scans the
text section for this six-byte indirect call form and decodes from
each caller's unwind start. This does not count register-indirect calls.

The function loads seconds at +4, compares the unsigned word against
921,600, multiplies by 0x91a2b3c5 and shifts right by 43. A second
comparison against 90,000 admits the entire 24th hour after midnight
in a raw record. The [test](../../../src/node115-base/tests/time_conversions.rs)
checks all 86,400 ordinary seconds directly through the calendar API,
all 921,600 raw words below the first guard through the scalar API,
the boundary itself, its successor and u32::MAX.

The conversion unwrap at `base/src/time.rs` line 57 column 44 uses
a zero-sized error with alignment one. The validation unwrap at
column 54 uses the eight-byte anyhow error and the hour diagnostic.
The [verifier](verify.py) checks the vtable layouts, three methods,
two resolved locations, formatter, literals, calls and unwind import.
Six helper bodies totaling 326 bytes match again. The integer conversion
Debug formatter at `0x155c410` is 291 versus 293 bytes in this build.
Its target references the 15-byte TryFromIntError name at `0x467658`.

## Rebuild

The [previous calendar comparison](../RE-001-node115-foundation-calendar-parse)
keeps the 188 and 195 byte results. In this [driver](main.rs) a second
error format prevents specialization to just one template. The default
195-byte result widened the guard and used the original register for
multiplication. Adding LLVM's sink pass delays the division until after
the first guard. This is a build choice. The same
[production source](../../../src/node115-base/src/time.rs) now yields 196
bytes with 144 equal raw and all 144 outside 13 relocations equal.
The 52 displacement bytes are accounted for individually. No new credit
for helpers, callers or data.

Use the pinned [map helper](../RE-001-node115-foundation-map-helpers)
offline dependencies. From the repository root run

```bash
p=research/work-items/RE-001-node115-foundation-hour
w=work/foundation-wave20-integrated
for i in c d; do
    bash "$p/build.sh" "$w/wo-$i" "$w/helpers-$i/release/deps"
    python3 -B "$p/verify.py" "$w/wo-$i"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline --features tokio-supervision
```

[Two offline comparisons](validation.txt) reproduce the [object bytes](rebuilt.hex)
and [records](records.json), including the negative helper result.
No captured executable was run.
