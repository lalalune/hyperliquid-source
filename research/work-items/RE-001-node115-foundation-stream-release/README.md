# RE-001 Foundation stream release and record handoff

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This extends the [writer](../RE-001-node115-foundation-liner/README.md), [daily buckets](../RE-001-node115-foundation-daily-liner/README.md) and [latency handoff](../RE-001-node115-latency-record-handoff/README.md). The question is how replacement and explicit flushing affect a prepared stream, including one that was never opened.

## Linked behavior

The hourly switch at `0x1546000` prepares the replacement and tests the first word of the old stream at +72 for the absent sentinel. Its release calls at `0x154619a` and `0x154633a` reach `0x154f2a0`. That body unconditionally obtains the lazy writer at `0x14c3950` before calling the buffer flush at `0x1533e80`. A returned error goes to `0x14c4d00`. It then releases the optional buffer at +24 before freeing the path. The [Rust destructor](../../../src/node115-base/src/liner.rs) follows this order. Release can create an empty file and can panic on initial open failure. Flush errors are discarded. The independent explicit flush at `0x14c3c90` uses the same first three callees. The observer call at `0x1548a00` uses slot `0x64e0038`.

The 477-byte handoffs at `0x4e3b880` and `0x4e3d2c0` check for an absent stream after rotation. When present, replacement precedes the encoder call and the timestamp at +156 is written after it returns. This field is initialized by the second clock read and changes even after a failed encoding. The first handoff calls `0x50e3c30`, which starts a 128-byte vector, calls `0x5a728d0`, discards the vector on error and adds a newline on success before calling `0x14c37f0`. The [daily liner](../../../src/node115-base/src/daily_liner.rs) accepts a supplied encoder for this path. The separate preframed byte interface keeps its input unchanged.

The optional final flush tests the stream byte at +170 and the shared byte through slot `0x64e0f88`. Both must be nonzero. The local byte starts clear at `0x1546970`. The [owner](../RE-008-line-writer-owners-115/README.md) sets it at `0x2af5a02`. The [process setter](../RE-008-mempool-txs-record-115/README.md) at `0x51cf3e7` writes one to zero-initialized storage. The implementation uses a relaxed atomic for the shared flag. Names, memory ordering and clock interface are inferred. No CLI mapping or durability claim is made.

## Whole function replay

| Start | Operation | Bytes | Raw equal |
| --- | --- | ---: | ---: |
| `0x14c3c90` | Explicit flush | 33 | 24 |
| `0x154f2a0` | Liner release including its custom Drop | 132 | 96 |
| `0x154ea30` | Optional buffered file release, rust-core | 133 | 105 |

All three are complete FDEs paired with complete compiler functions. The [records](records.json) and [object bytes](rebuilt.hex) preserve all 19 four-byte displacement fields, raw differences and bound destinations. The [verifier](verify.py) checks the four distinct callee bodies from the earlier writer probe separately. Its 209-byte error destructor also agrees at `0x1538380`. The callee witnesses and the three new bodies come from separate builds. The 213-byte release at `0x4e507b0` reaches the same lazy writer and flush but inlines more cleanup. It remains uncredited, as do the two handoffs, the supplied record format and complete component identity.

The [tests](../../../src/node115-base/tests/daily_liner.rs) exercise file creation on release, publication on a failed encoding, rejected partial output, both flag combinations with one flag set, neither flag, both flags and growth at the exact initial capacity. The [log](validation.txt) includes two builds, mutations of the target in memory, and reconstructed tests. No captured binary executes.

## Reproduce

Use Rust 1.95.0 Linux x86-64 and the locked dependencies from the [time error replay](../RE-001-node115-foundation-time-errors/README.md). New code is MIT. Rust sysroot code is MIT OR Apache-2.0. Recheck the linked [liner probe](../RE-001-node115-foundation-liner/README.md) separately.

```sh
packet=research/work-items/RE-001-node115-foundation-stream-release
w=work/foundation-wave20-integrated
for repeat in a b; do
    d=$w/errors-$repeat/release/deps
    out=$w/release-$repeat-1
    mkdir -p "$out"
    rustc +1.95.0 --crate-name opener --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=1 -C lto=thin -C save-temps --out-dir "$out" \
        -L "dependency=$d" --extern "chrono=$(echo "$d"/libchrono-*.rlib)" \
        --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/main.rs"
    python3 "$packet/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```
