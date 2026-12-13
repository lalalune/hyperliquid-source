# RE-001 · Line writer cadence and shared duration conversion

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with [cadence.rs and boundary tests](../../../src/node115-base/src/cadence.rs). Independent MIT Rust, Rust 1.95.0 sysroot and vendored Chrono 0.4.38 under MIT OR Apache-2.0.

## Target and result

The [flush-gate analysis](../RE-008-abci-step-observer-flush-115/README.md) traced a 16-byte cell at `0x64efce0`, a caller at `0x14c3b30` and the shared time gate at `0x154ce40`. The [interval predicate](../RE-001-node115-liner-flush-admission/README.md) establishes finite nonnegative values including negative zero. This replay checks both Once callbacks and the whole time conversion called through slot `0x64e0f70` at `0x154ce88`.

| FDE | Owner | Raw equal | Outside relocations |
|---|---|---:|---:|
| `0x15ed960..0x15edb81` | shared duration conversion | 521/545 | 521/521 |
| `0x14c3f80..0x14c3fb4` | core FnOnce vtable shim | 40/52 | 40/40 |
| `0x14c2030..0x14c2064` | std Once closure | 40/52 | 40/40 |

[Rebuilt bytes](rebuilt.hex) and [records](records.json) preserve the complete comparisons. The masks are twelve four-byte PC32 or GOTPCREL object relocations, each with addend −4. Both 52-byte functions have the same instructions. Their vtable slots at +24 and +32 distinguish them. The verifier compares the cell state, vtable layout, Once source path and coordinates, two panic destinations, five floating-point loads and the round implementation at `0x63efe40`. Only the 545-byte wrapper counts as first-party. Its component assignment follows the shared utility used by the line writer. Its exact source path is unknown.

Normal conversion rounds to the nearest nanosecond with ties to even. On conversion failure the target rounds the input multiplied by one million, maps a nonfinite result to zero, bounds finite results and converts from microseconds. Directly casting the rounded finite result produced only 502 bytes. The explicit range check and clamp recovered the complete function. The gate caps total nanoseconds at i64::MAX, adds them to the saved calendar time, and falls back to the maximum timestamp on overflow. Equal or earlier timestamps leave the state untouched. These comparisons model the flush decision separately from [opening and writing](../RE-001-node115-foundation-liner/README.md).

## Limits and negative results

The setting is read through the environment lookup at `0x5c9a340`. Lookup failure selects 60.0. Parse failure and invalid numeric range take different panic paths at `base/src/liner.rs:17:74` and `17:84`. At `0x14c488f` the pointer passed for the parse error selects a vtable whose +24 leads to `0x14bb880`. Its two RIP-relative strings are ParseFloatError and kind. This clarifies a separate regex-automata machine-code match in the shared registry. Operand-normalized agreement alone cannot settle formatter ownership. That comparison is unchanged and receives no new credit here.

The production module compiled in isolation emits 360 bytes for the configuration callback versus 349 and 236 for the gate versus 416. The report preserves both mismatches. Original names, complete data identity and exact code generation in one linked program remain open. The tests cover environment errors without changing the process environment, both zeros, positive and negative subnormals, maximum finite input, malformed values, nanosecond ties, carry, microsecond saturation, rollback, midnight equality and calendar overflow.

## Replay

From the repository root with cached dependencies run the two locked builds documented in the [weighted comparison](../RE-001-node115-foundation-quorum-fold/README.md), then run

```sh
w=work/foundation-wave20-integrated
packet=research/work-items/RE-001-node115-foundation-cadence
for repeat in a b; do
    d="$w/weights-$repeat/release/deps"
    rustc +1.95.0 --crate-name cadence --edition=2024 --crate-type=lib -C opt-level=3 \
        -C overflow-checks=yes -C relocation-model=pie --emit=obj -o "$w/cad-$repeat.o" \
        -L "dependency=$d" --extern "chrono=$(ls "$d"/libchrono*.rlib |head -1)" src/node115-base/src/cadence.rs
    python3 "$packet/verify.py" "$w/cad-$repeat.o"
done
cmp "$w"/cad-a.o "$w"/cad-b.o
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```

The [offline log](validation.txt) includes twelve rejection controls per run. No captured executable was run.
