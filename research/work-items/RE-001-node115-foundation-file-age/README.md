# RE-001 File modification age and directory fallback

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus Foundation changes. The [earlier location edge](../RE-001-node115-loc-edge-1567c37/README.md) establishes the call from `base/src/fodname.rs:29:35`. This work follows both branches, the age calculation, its errors and the decision over multiple entries.

## Observations

The 1,543-byte caller at `0x1567c10` reads a tag at offset zero and a path pointer and length at offsets 16 and 24. For tag 1, slot `0x64e09c8` points to the listing helper at `0x1501f40`. It probes the directory, passes the literal `find` and the path to a command builder, and on success constructs an ordered tree from the resulting lines. The caller walks 24-byte entries and invokes `0x1505b70` through slot `0x64e0a50`. Error values are dropped at `0x1567e81` and `0x1568076`. From the first success onward the comparisons at `0x156809c` and `0x15680a6` retain the smaller value, with a signed bit ordering for unordered pairs. When no lookup succeeded, the call at `0x1567eda` uses the original path. The other tag branch goes directly to that helper at `0x1567ebc`.

[Independent Rust implementation](../../../src/node115-base/src/file_age.rs) exposes these branches as File and Directory. The listing function is supplied by the caller. The original helper's process launch, output parsing, all tag meanings and the full caller's machine code remain outside this result. The age observation does not establish a date/hour naming convention.

The single-path helper gets metadata and reads its modification timestamp. It subtracts the timestamp from the current system time. The multiply by `0x10624dd3` followed by the 38-bit shift truncates fractional nanoseconds to microseconds. The result divides by 1,000,000 and adds whole seconds as f64. The nonfinite guard selects zero. A future timestamp instead returns a formatted clock error. The two I/O handlers have indistinguishable normalized instruction bodies. Following the actual relocations from the parent separates the metadata and modification-time messages, including the invalid-timestamp case.

## Complete comparisons

| Address | Body | Raw equal / bytes | Four-byte relocation fields |
| --- | --- | ---: | ---: |
| 0x1505b70 | File age | 313 / 360 | 14 |
| 0x1505d60 | Metadata failure | 90 / 115 | 8 |
| 0x1505ce0 | Modification-time failure | 90 / 115 | 8 |
| 0x5caab50 | std SystemTimeError display | 21 / 25 | 1 |

The [raw records](records.json) preserve the compiler and target hashes, masks, bindings and differences. The [object bytes](rebuilt.hex) are from rustc only. Every unmasked byte agrees. The first three functions contribute 590 application bytes. The formatter belongs to std. Two further complete std comparisons at `0x5c842e0` and `0x5c84210` recheck existing coverage with no new credit. Their internal relocations, system metadata internals and I/O cleanup are outside this proof. A prior equivalent-looking implementation using `SystemTime::elapsed` generated 356 bytes. Explicit `SystemTime::now().duration_since(modified)` reproduced all 360.

## Offline replay

Follow the [locked timestamp build](../RE-001-node115-foundation-time-errors/README.md) to populate two independent dependencies directories. Use rustc 1.95.0 on Linux x86-64, the MIT production module, anyhow 1.0.86 and tikv-jemallocator under their upstream licenses. No replay executable or captured binary is run.

```sh
packet=research/work-items/RE-001-node115-foundation-file-age
w=work/foundation-wave20-integrated
for build in a b; do
    d="$w/errors-$build/release/deps"
    out="$w/ageproof-$build"
    mkdir -p "$out"
    rustc +1.95.0 --crate-name faprobe --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=1 -C lto=thin -C save-temps \
        --out-dir "$out" -L "dependency=$d" --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/main.rs"
    python3 "$packet/verify.py" "$out"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```

[Validation](validation.txt) includes two comparisons and corruption controls below the digest check. [Tests](../../../src/node115-base/tests/file_age.rs) use transient paths with synthetic timestamps. They cover directory fallback, mixed failures and successes, missing paths, future times and file bypass. The module tests bound sub-microsecond truncation and the maximum Duration.
