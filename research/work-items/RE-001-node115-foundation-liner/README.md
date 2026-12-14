# RE-001 · Lazy append writer and three I/O error paths

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus [liner.rs](../../../src/node115-base/src/liner.rs) and [rotation tests](../../../src/node115-base/tests/liner_rotation.rs). Independent MIT Rust, unmodified Rust 1.95.0 sysroot under MIT OR Apache-2.0 and the same locked allocator as the [map replay](../RE-001-node115-foundation-map-helpers/README.md).

## Observed and reconstructed

The [capture append analysis](../RE-017-node115-capture-append-open/README.md) established the flags and buffer size. The [latency handoff](../RE-001-node115-latency-record-handoff/README.md) left the optional writer call unresolved. This replay binds its destination to a lazy append writer and the flush helper to BufWriter. The production method uses a String and Option of BufWriter of File. Their original names remain unknown.

| FDE start | Interpretation | Raw equal | Outside relocations |
|---|---|---:|---:|
| `0x14c3950` | return existing writer or create with 16 KiB capacity | 316/354 | 310/310 |
| `0x14c3ac0` | open failure, path then I/O error | 74/103 | 71/71 |
| `0x1565e50` | child debug then I/O error | 75/103 | 71/71 |
| `0x1565ec0` | command, argument list and I/O error | 86/120 | 84/84 |

The call at `0x14c3a57` reaches `base/src/liner.rs:75:29`. Two direct calls at `0x1565bbc` and `0x1565da4` reach `base/src/ren.rs:209:21` and `262:21`. The two 103-byte bodies agree with either source after relocation masking. Their location pointers and formatter functions distinguish them. The verifier checks both sets of source and target references, format template bytes, I/O Display, panic and cleanup destinations. [diagnostics.rs](diagnostics.rs) models the two ren error captures with borrowed inputs. It does not start processes or infer the parent's complete control flow.

[records.json](records.json) and [rebuilt.hex](rebuilt.hex) preserve all comparison inputs, symbols and bindings. The nine new FDEs have 66 four-byte ELF PC32, PLT32 or GOTPCREL fields with addend −4. For the four first-party bodies all 36 fields are bound. Five distinct sysroot bodies add 803 dependency bytes. They include the 292-byte OpenOptions::open, two formatter adapters, the 133-byte optional writer destructor and 346-byte flush_buf. Three previously registered matches (the 205-byte argument list formatter and two 209-byte I/O error destructors) are rechecked separately. Internal open and flush callees, vtable contents, source coordinates and whole-program data identity are not claimed.

The harness retains addresses for comparison only. Omitting the error destructor root caused the compiler to pass the value instead of its address at +80 or +97. Omitting the flush root left the writer at 430 bytes. At 16 codegen units the writer matches but its optional writer destructor and flush_buf have lengths 125 and 325. A single unit reproduces those two bodies but emits a 566-byte writer. The 301-byte Child debug implementation differs despite matching length. The records credit no combined linked image or child formatter body beyond the nine-byte reference adapter.

## Offline verification

First build the locked map replay as documented there, using build c. Then from the repository root in Bash run

```sh
w=work/foundation-wave20-integrated
packet=research/work-items/RE-001-node115-foundation-liner
d=$w/helpers-c/release/deps
for repeat in a b; do
    for units in 16 1; do
        out=$w/liner$units-$repeat
        mkdir -p "$out"
        rustc +1.95.0 --crate-name diag_probe --edition=2024 -C opt-level=3 -C overflow-checks=yes \
            -C relocation-model=pie -C codegen-units="$units" -C lto=thin -C save-temps --out-dir "$out" \
            -L "dependency=$d" --extern "tikv_jemallocator=$(ls "$d"/libtikv_jemallocator-*.rlib | head -1)" "$packet/main.rs"
    done
    python3 "$packet/verify.py" "$w"/liner{16,1}-$repeat
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```

[Results](validation.txt) include negative controls for each new entry, all masked operands and both templates. The tests exercise create, append after rotation, buffer capacity, deferred opening, reuse after rename, and retry after an open error. Only the reconstructed tests run. Neither the captured ELF nor the comparison binaries run.
