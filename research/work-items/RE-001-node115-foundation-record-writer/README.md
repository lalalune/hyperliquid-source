# RE-001 Record output and directory error dispatch

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus the integrated Foundation changes. The question was how the [lazy writer](../RE-001-node115-foundation-liner/README.md) and [period gate](../RE-001-node115-foundation-cadence/README.md) are sequenced and how a failed directory creation becomes an error. See also the [database helper](../RE-009-node115-db-hub-ownership/open.rs) and [observer writer](../RE-008-abci-step-observer-writer-115/README.md).

## Observations and reconstruction

* The opener at `0x14c3b30` calls the path routine at `0x15020f0` via slot `0x64e0028` before initializing the stream. Path traversal and UTF-8 validation select the parent, falling back to the original input. After testing the directory the helper requests recursive creation with mode 0777. Its failure branch calls `0x1500b90` at `0x15021b5`. The format at `0x431532` is the compact encoding of `ensure_dirs {dir}: {error}`.
* At `0x14c37f0`, lengths strictly below remaining space take the memcpy branch. The slow write at `0x14c3882` uses slot `0x64e0010`. Both success and discarded error reach the gate at offset 56. A true result obtains the writer again, flushes it and drops any flush error. This establishes ordering for a supplied byte slice. Framing, upstream formats and delivery guarantees remain outside this result.
* [Production code](../../../src/node115-base/src/record_writer.rs) uses std paths, the reconstructed writer and a per-stream time gate. Names are inferred. A second metadata failure forces the cached argument summary and discards its value. The [build-mode replay](../RE-001-node115-foundation-build-mode/README.md) verifies this entire probe. [Tests](../../../src/node115-base/tests/record_writer.rs) cover directory preparation, deferred file creation, threshold equality, rollback, nanosecond crossing, raw bytes, reopening, a write beyond capacity and the error text for a file blocking creation. The child process runs only the rebuilt test with an isolated period.
* Complete compiler/target sizes for the enclosing path routine, opener, write and cold write were 209/210, 341/342, 169/171 and 263/277 bytes. The path candidate tests a byte instead of a dword and calls its probe directly. Register allocation, stack stores and call encodings differ in the others. No credit for these four or the 173/209-byte I/O error cleanup in this build.

## Full FDE results

[Raw records](records.json) include all relocation masks, raw byte differences, addresses and body hashes. [Compiler bytes](rebuilt.hex) come from post-ThinLTO objects. Only compiler relocation fields (four bytes each) are masked. The 115-byte diagnostic has 90 raw equal bytes. The remaining ten new functions are dependencies. Together the eleven match at 831 of 1,001 raw bytes and everywhere outside 46 relocations. Ten previously counted FDEs (727 bytes) are retained separately. These include the path formatter and the [owned String specialization](../RE-001-node115-foundation-time-errors/README.md).

The formatter at `0x150d950` reaches both String and static str constructors. Both dispatch tables were followed through their six absolute relocations, including the shared no-backtrace method. The str specialization uses the 16-byte type identifier at `0x4503e0`. Its borrowed Error and Display tables have null drops, size 16 and alignment 8. The boxed pair has size 72. The verifier also follows the String cleanup to the LazyLock drop and its Once failure location. Nested trait slots, allocator and GOT targets are bindings only unless explicitly compared. No linked-image or complete Foundation equivalence is implied.

## Offline replay

First run both [locked timestamp builds](../RE-001-node115-foundation-time-errors/README.md) in clean directories. The MIT harness includes the actual production sources. Dependencies are Chrono 0.4.38, anyhow 1.0.86 and the locked allocator under their upstream terms. Use rustc 1.95.0 on Linux x86-64. No captured artifact or replay executable runs.

```sh
packet=research/work-items/RE-001-node115-foundation-record-writer
w=work/foundation-wave20-integrated
for build in a b; do
    d="$w/errors-$build/release/deps"
    out="$w/obs-$build"
    mkdir -p "$out"
    rustc +1.95.0 --crate-name opener --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=16 -C lto=thin -C save-temps \
        --out-dir "$out" -L "dependency=$d" --extern "chrono=$(echo "$d"/libchrono-*.rlib)" \
        --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/main.rs"
    python3 "$packet/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```

[Offline log](validation.txt) includes both comparisons and test results. Controls on authenticated image copies change opcodes, a caller displacement, format, type identifier, dispatch pointer, formatter GOT slot and trait layout.
