# RE-001 Timestamp error allocation and dispatch

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus the integrated time utilities. The [bucket replay](../RE-001-node115-foundation-bucket-timestamp/README.md) found a 105-byte candidate for the 110-byte String error constructor. This executable replay retains both string forms and time entry points through an rlib. It follows the actual relocations from the integrated timestamp diagnostic at `0x1567a50` in its own compilation unit.

## Results

| anyhow 1.0.86 operation | #115 start | Raw equal / complete bytes |
| --- | --- | ---: |
| Error::msg with owned String | 0x14cbdd0 | 96 / 110 |
| Error::construct | 0x14cc590 | 143 / 167 |
| object_drop | 0x14cb790 | 91 / 114 |
| object_ref | 0x14cb650 | 8 / 12 |
| object_boxed | 0x14cb9a0 | 7 / 11 |
| object_downcast | 0x14cba20 | 29 / 33 |
| object_drop_front | 0x14cbd80 | 57 / 72 |
| no_backtrace | 0x14cb8c0 | 3 / 3 |

All eight match outside 23 four-byte compiler relocations. One is raw identical. The 120-byte integrated diagnostic and the 90-byte compiler cleanup at `0x14c4960` also match and are retained as supporting comparisons with no new coverage. The other 522 bytes belong to the dependency. [Raw records](records.json) include target and compiler hashes, byte differences, relocation offsets, and resolved calls. The [rebuilt bytes](rebuilt.hex) are extracted only from the post-ThinLTO compiler objects.

The constructor assembles an 80-byte object, requests 80 bytes from the allocator and stores the table at `0x63fa198`. All six entries were followed by index from this exact specialization. Its downcast compares against the same 16-byte String type identifier as the target at `0x454c30`. The borrowed and boxed Error tables at `0x63f9a38` and `0x63fa0c8` describe 24- and 80-byte layouts, both aligned to 8. After the quorum integration the compiler placed the constructor in another codegen unit. The verifier follows the complete promoted symbol to its defining object before stripping the local LLVM suffix in the report. The same 522 bytes and target edges survived this split. Two nested method labels changed through compiler alias selection, from MessageError to String drop glue and from source to cause. The verifier checks all nine pointers per table and their Display supertrait layouts, including the shared destructor and formatter. These nested pointers are address bindings. Complete comparison of the nested method bodies, allocator and backtrace internals remains open. The private hour routine and clock discrepancies in the [calendar replay](../RE-001-node115-foundation-calendar-parse/README.md) remain open.

With the additional cadence code in node115-base, the default partition produced a 159-byte cleanup at the 90-byte target `0x14c4960`. Eight codegen units for node115-base recovered the 90-byte cleanup. After adding the record writer, eight produced 84 bytes. The record writer replays used sixteen and reproduce the original 90 bytes. The reconstructed instruction bytes are unchanged, while the compilation unit and Rust symbol hashes differ. Use clean output directories to avoid mixing objects from different profiles.

## Reproduce

Use Linux x86-64, rustc 1.95.0, the integrated MIT sources, the unmodified vendored anyhow 1.0.86 (MIT OR Apache-2.0) and the locked allocator packages under their upstream licenses. Neither executable is run.

```sh
packet=research/work-items/RE-001-node115-foundation-time-errors
for build in a b; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/errors-$build"
    cargo +1.95.0 rustc --config "profile.release.package.node115-base.codegen-units=16" --bin error-probe --manifest-path "$packet/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    python3 "$packet/verify.py" "$CARGO_TARGET_DIR/release/deps"
done
```

After the stream release integration the 16-unit build produced a 159-byte cleanup at `0x14c4960`. With 12 units the full 90 bytes agreed again, along with all eight registered dependency bodies. After lock tracking, 12 produced 159 bytes. Both current builds use 16 units and reproduce all ten bodies, including the 90-byte cleanup.

The [offline log](validation.txt) records independent builds and corruption checks. Controls operate on copies after ELF authentication. Each opcode mutation fails comparison. A substituted downcast slot, redirected allocator slot, flipped type identifier and wrong boxed size each fail the corresponding data check.
