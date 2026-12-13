# RE-001 Directory entries and process diagnostics

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus Foundation changes. This follows the [directory age branch](../RE-001-node115-foundation-file-age/README.md) through the filter and output decoding. The [Rust implementation](../../../src/node115-base/src/listing.rs) takes supplied process results. It never runs a command.

## Observations and inferred semantics

The call at `0x1502084` enters `0x15b57a0`, which constructs a tree. It calls `0x153fe90` to collect entries and `0x1539de0` to build from sorted records. The former calls the predicate at `0x153fee6`. That predicate uses metadata, compares the file type to 0x8000 and drops lookup errors after forcing the [argument cache](../RE-001-node115-foundation-build-mode/README.md). The reconstruction splits on LF and collects unique regular paths in lexical order. A failed listing yields an empty set, so the caller falls back to the directory.

Slot `0x64e0960` points to `0x1536720`. The process I/O error at `0x15367cd` formats the command and error. The nonzero status branch formats the command and borrows the entire Output for Debug. Only successful stdout reaches UTF-8 decoding. The conversion at `0x15368ef` propagates Utf8Error. The call at `0x153694f` trims the buffer as a whole before copying. [Tests](../../../src/node115-base/tests/listing.rs) cover error precedence, typed UTF-8 failure, Unicode whitespace, interior CR, duplicate paths, a symlink, a directory and a missing file.

## Complete function comparisons

Two independent builds at each partition count reproduce [these records](records.json) and [compiler bytes](rebuilt.hex). The one-unit build retains the predicate through a borrowed trait object in the probe. Every unmasked byte agrees. Only four-byte ELF relocation fields are masked. Address bindings include the two diagnostic templates, the argument cache cell, the Once callbacks, six anyhow slots, borrowed and boxed trait layouts, and the 16-byte Utf8Error TypeId. Nested dispatch targets and allocator internals still require separate body comparisons.

| Scope | FDE starts | New bytes |
| --- | --- | ---: |
| Foundation predicate and I/O error | 0x150bd10, 0x1536a10 | 301 |
| alloc and core formatting and tree construction | 0x1531e10, 0x1560030, 0x1539de0 | 236 |
| anyhow formatting, conversion, construction and three methods | 0x153dd10, 0x14cc950, 0x14cc1b0, 0x14cb5e0, 0x14cb950, 0x14cba50 | 326 |

Three other anyhow methods at `0x14cb660`, `0x14cbc90` and `0x14cb8c0` recheck prior coverage. The process adapter measures 584 or 517 bytes against 737, and the collection adapter 3,018 or 197 against 432. Neither reproduces its whole caller. Process creation, the full collection chain and component identity remain open.

## Offline replay

Use the locked dependencies from the [time error builds](../RE-001-node115-foundation-time-errors/README.md), rustc 1.95.0, the MIT modules above and the upstream licensed anyhow and allocator dependencies. No probe or captured binary runs.

```sh
packet=research/work-items/RE-001-node115-foundation-listing
w=work/foundation-wave20-integrated
for build in a b; do
    d="$w/errors-$build/release/deps"
    for units in 1 16; do
        out="$w/listing-$build-$units"
        mkdir -p "$out"
        rustc +1.95.0 --crate-name faprobe --edition=2024 -C opt-level=3 -C overflow-checks=yes \
            -C relocation-model=pie -C codegen-units="$units" -C lto=thin -C save-temps \
            --out-dir "$out" -L "dependency=$d" --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" \
            --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/main.rs"
    done
    python3 "$packet/verify.py" "$w/listing-$build-1" "$w/listing-$build-16"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test listing
```

The [offline log](validation.txt) includes both comparisons and corruption controls on copies of the authenticated image.
