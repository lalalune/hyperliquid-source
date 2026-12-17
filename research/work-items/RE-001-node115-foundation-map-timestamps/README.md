# RE-001 Map entries with optional timestamps

Target Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Scope is the production `L1Map::entry` and `Entry::or_default` in `src/node115-base/src/l1_map.rs`. The [caller layouts](../../../src/node115-base/tests/timed_entries/rows.rs) and [tests](../../../src/node115-base/tests/timed_entries.rs) exercise the map. The caller-specific types remain test inputs because the surrounding logic belongs to other components.

## Results

The [previous attempt](../RE-012-node115-wave20-fp-base-node-forks-census/README.md) left three functions with seven differences apiece. The field at +8 in the 24-byte value and +32 in the 48-byte value accepts a 12-byte timestamp. A zero first word denotes absence. Chrono 0.4.38 `Option<NaiveDateTime>` has this niche. Declaring it ahead of the counter puts the zero stores in the observed order while Rust places the 8-byte counter first in memory. Reversing those declarations for the counted time still gives a 332-byte function but differs at offsets 41–45, 49 and 53.

| Map lookup | Default | Callers of default | Tree and ring callees | Raw equal |
|---|---|---|---|---:|
| 0x2db4460 | 0x2422570 | 0x2c2ce8b | 0x26d71c0, 0x24bb380 | 315/332 |
| 0x4dcbc40 | 0x4da6390 | 0x5569b47, 0x556a1d7 | 0x51f4e90, 0x57e9380 | 314/332 |
| 0x3ccc2a0 | 0x3f18790 | 0x38b75a9 | 0x3707e20, 0x454db50 | 318/337 |

The first two rows share one rebuilt function. The callers compare the returned count against 9, reject higher values and otherwise write the timestamp as a dword followed by a qword. Clearing the field uses a lookup and clears the first dword on a hit. The count survives. The function at `0x2c2cb40` converts milliseconds into a calendar day, seconds and nanoseconds before the set path.

The last row initializes two zero accumulators, a period of 120, an absent timestamp and a zero counter. The caller checks two prices before the lookup. The division and subtraction precede a magnitude check against 0.1. The diagnostics reference “large ema relative diff” and “missing oracle or mid px”. The tests start at the arithmetic after that processing. From `0x38b7814` the weight is 1 for a missing timestamp and otherwise the nonnegative elapsed seconds with a fractional part. Strictly above the period the path at `0x38b7430` clears the row, retains a period of at least 10 and skips the observation. Otherwise the prior accumulators are scaled by 1 − 1/period, the numerator uses fused multiply-add, and the counter saturates. This differs from the exponential factor observed in the [latency update](../RE-001-node115-foundation-ema/README.md).

## Comparison limits

The [records](records.json) include complete target FDE hashes, decoded caller slices, operand bindings and offsets into the [raw compiler bytes](rebuilt.hex). The three default functions add 1,001 first-party bytes. The only masks are 15 four-byte compiler relocations. Direct helper destinations, the panic slot, the literal and the target and reconstructed source locations are checked. Paths and coordinates differ. The nine previously registered lookup and insertion functions are rechecked with no additional credit.

The one-unit object reproduces the defaults. Its insertion helpers have different extents. The 16-unit ThinLTO build of the same source reproduces the lookup and insertion bodies using the same insertion symbol names, while its defaults measure 342 and 351 bytes. Both runs use the map implementation from the locked helper build. The two configurations do not establish simultaneous identity of a linked image. Nested helper operands, nominal caller types, full business logic, data and component identity remain open.

## Reproduce

Use Linux x86-64 rustc 1.95.0 and Capstone 5.0.7. The independent Rust is MIT. The Rust sysroot and upstream dependencies retain their licenses. Only reconstructed tests execute. All target analysis is static.

```sh
p=research/work-items/RE-001-node115-foundation-map-helpers
dt=research/work-items/RE-001-node115-foundation-map-timestamps
for i in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$i"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$p/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    out="work/foundation-wave20-integrated/stamps-$i"
    bash "$dt/build.sh" "$CARGO_TARGET_DIR/release/deps" "$out"
    python3 -B "$dt/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked --test timed_entries
```

The [offline log](validation.txt) covers both replays and tests. Each replay rejects changes to 19 context anchors, each default's first instruction and every masked operand.
