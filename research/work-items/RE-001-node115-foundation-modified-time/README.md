# RE-001 Whole-second file timestamps and reload decisions

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus the integrated Foundation changes. This follows the [gossip timestamp analysis](../RE-012-node115-gossip-mtime-precision/README.md) and [rate configuration](../RE-012-node115-rate-config/README.md).

## Timestamp production

The [shared source](../../../src/node115-base/src/time/modified.rs) reproduces `0x15027d0..0x15028e1`. Slot `0x64e0930` resolves to the metadata routine. After rejecting nanoseconds at or above one billion, the function subtracts the epoch through `0x5c84210` and rejects elapsed seconds with nonzero high 32 bits. It divides the low word by 86,400, adds 719,163 and calls Chrono at `0x1628f50`. The successful result stores the date, second of day and a zero fraction. The unwrap carries `base/src/time.rs:71:55`. Both metadata errors and the invalid timestamp case reach `0x14cc980`. Pre-epoch and integer range errors reach `0x14cc830` and `0x14cc9f0`.

## Reload observation

The 748-byte caller at `0x57d2c90` invokes the clock and shared cadence check before loading metadata through `0x64e0a10`. The error branch drops the metadata error and returns false. At `0x57d2d19` the packed date is compared signed, then seconds and fraction unsigned. Only a strictly newer timestamp reaches the loader. On failure, the new error replaces the old one at +88. The caller at `0x4fbb630` consults this field after checking for changes. Success replaces the value and all three timestamp words, clears the stored failure and touches the build-mode cache. The [implementation](../../../src/node115-base/src/file_mod_time_tracker.rs) uses supplied observation time, decoder and diagnostic sink. The reporter models message content. The original payload type, initialization variants, logging internals and complete caller bytes remain open.

[Tests](../../../src/node115-base/tests/file_mod_time.rs) use synthetic files, including fractional stamps, a pre-epoch stamp, u32::MAX and the first overflowing second. They exercise equal and older versions, strict cadence, metadata failure, decoder failure, retry of the same version, stale diagnostics and success.

## Byte evidence

The reader has 233 of 273 bytes raw equal. One codegen unit gave equal length but failed the instruction comparison. Sixteen reproduced the reader and the error paths twice. [Records](records.json) contain 20 new complete FDEs with 1,375 bytes, including 19 dependencies. Two handlers shared with the record writer and four supporting comparisons are recorded separately. The I/O error destructor at `0x14cb850` remains unequal at offsets 23 and 58, where the compiler loads a word and the target takes its address. Neither it nor the polling caller receives credit.

The [verifier](verify.py) checks every four-byte displacement, all three six-entry error tables, Error and Display slots, layout, three TypeIds, panic source location, invalid timestamp and caller decisions. [Offline validation](validation.txt) includes two builds, mutations and the integrated tests. This is local evidence for selected bodies. The original dependency graph, remaining helpers, linked data and whole component identity are unproven. New code is MIT. Chrono, anyhow and the compiler runtime retain upstream terms.

## Reproduction

Use the locked [error replay](../RE-001-node115-foundation-time-errors/Cargo.toml) for dependencies. From the workspace root with Rust 1.95.0 and the crates cached locally, run the following. Only rebuilt tests execute.

```bash
w=work/foundation-wave20-integrated
p=research/work-items/RE-001-node115-foundation-modified-time
for rep in a b; do
    export CARGO_TARGET_DIR="$PWD/$w/errors-$rep"
    cargo +1.95.0 build --manifest-path research/work-items/RE-001-node115-foundation-time-errors/Cargo.toml --locked --offline --release
    d="$CARGO_TARGET_DIR/release/deps"
    out="$w/mtfinal-$rep-16"
    mkdir -p "$out"
    rustc +1.95.0 --crate-name faprobe --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=16 -C lto=thin -C save-temps --out-dir "$out" \
        -L "dependency=$d" --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
        --extern "chrono=$(echo "$d"/libchrono-*.rlib)" "$p/main.rs"
    python3 -B "$p/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline
```
