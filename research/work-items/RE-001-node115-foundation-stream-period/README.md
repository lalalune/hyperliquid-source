# RE-001 | Line stream flush interval

Node #115 Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with local changes.
Static analysis and independently built Rust only.

## Evidence

The [stream constructor](../RE-001-i3906-foundation-core-logic-wave1)
loads the lazy cell through `0x64e0030`. Its initial state at
`0x64efce0` is 3 at offset eight, with the relative relocation at
offset zero pointing to `0x14c4770..0x14c48cd`. The [probe](main.rs)
reproduces the cell layout, relocation to the initializer and its complete
349-byte body. The two fallback loads use binary64 60 at `0x459718`.
Only failure of the environment lookup selects that fallback. A successful
lookup supplies the text to the f64 parser through `0x64e0048`.

The predicate checks unsigned bits minus one against 2^52 minus one
for positive subnormals, accepts either signed zero using a magnitude mask,
and accepts normal numbers only with the sign bit clear. This is consistent
with a finite value greater than or equal to zero, including negative zero
with its original bits. The two failures have locations in
`base/src/liner.rs` at line 17. Column 74 uses ParseFloatError Debug
through the table at `0x63f8e60`. Column 84 calls the Option failure.
The exception table at `0x172cd4` protects both calls and parsing,
with cleanup at `0x14c48af`. All 20 table bytes agree directly.

The [earlier cadence build](../RE-001-node115-foundation-cadence)
and the constructor probe use a split initializer. A direct match on
the lookup gave 351 bytes in a separate trial. Binding the error gave
349 bytes with an incorrect discriminant test at offsets 37, 41 and 42.
Checking the lookup and explicitly dropping the failed result reproduces
the shared capacity load, byte test and signed allocation check. This
is a source-level reconstruction. The original syntax remains unknown.

The [verifier](verify.py) checks every displacement, both unwrap sites,
the error vtable, state, literals and cleanup ranges. There are 289
equal raw bytes, with 289 of 289 equal outside 15 relocation fields.
Four supporting functions match again. The local environment lookup
is 519 versus 489 bytes and the allocator is checked by slot only.
Only the initializer receives new credit. See [records](records.json)
and [raw object bytes](rebuilt.hex).

## Replay

Use the offline [map helper dependencies](../RE-001-node115-foundation-map-helpers)
from the repository root.

```bash
p=research/work-items/RE-001-node115-foundation-stream-period
w=work/foundation-wave20-integrated
for i in c d; do
    bash "$p/build.sh" "$w/wq-live-$i" "$w/helpers-$i/release/deps"
    python3 -B "$p/verify.py" "$w/wq-live-$i"
done
```

In each [offline run](validation.txt), the [test](checks.rs) starts
17 child processes with isolated settings. Each reads both the probe
and a copy of [production cadence](../../../src/node115-base/src/cadence.rs)
with only the cell visibility changed. Checks include missing and
non-Unicode settings, exact signed zero, subnormal and normal boundaries,
the largest finite value, malformed text, negative values, overflow,
nonfinite values and repeat access after poisoning. The functional tests
and the ThinLTO object comparison are separate builds. No node execution
or full component identity is claimed.

## Migration

The packet comes from [PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `7adac285933c50483f273e3400e0e67514ae64f7`. The original builds used edition 2024.
Both builds in the [current log](validation.txt) use edition 2021 with rustc 1.95.0,
ThinLTO, optimization level 3 and checked overflow. The object bytes are unchanged.
Registered as one first-party Foundation window. No gate change.
