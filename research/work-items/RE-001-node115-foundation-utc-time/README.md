# RE-001 Foundation UTC conversions

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source baseline `043140db1f03cf49f10d462436a5f385ad28abb3`. The question is which Chrono operations and application-level conversions reproduce the three time helpers. The inputs are the authenticated ELF and locally compiled Rust. The comparison is static.

## Findings

| ELF VA, exclusive end | Operation | Raw-equal bytes | Other operands |
| --- | --- | ---: | --- |
| `0x1567990..0x1567a38` | Convert a packed calendar timestamp to whole Unix milliseconds, clamp negative results to zero | 168/168 | None |
| `0x1567a40..0x1567a46` | Delegate the clock read to `Utc::now` | 2/6 | RIP displacement to GOT slot `0x64e0990` |
| `0x1567ba0..0x1567c0e` | Compute the magnitude of a signed calendar duration in binary64 seconds | 98/110 | GOT call via `0x64e0fc0`, two reads from `.rodata` |

Each interval starts at the address of an ELF RELATIVE relocation's referent and covers the complete FDE through its return or tail jump. The labels describe the independently authored wrappers. A target source-level type name cannot be distinguished from a layout-equivalent newtype here.

The millisecond helper reads a date word and two time words, truncates nanoseconds to milliseconds, then applies a signed positive clamp. The separate RE-014 packed-millis packet examined five inlined projections. The standalone entry at `0x1567990` matches the compiled wrapper byte for byte. A caller at `0x1826e0b` calls its slot `0x64e1268`.

The duration helper takes two timestamp pointers. It calls the 411-byte Chrono subtraction body at `0x162a290`. Our locked build reproduces all 399 bytes outside that callee's three relocation operands. The wrapper obtains seconds truncated toward zero and the corresponding signed nanoseconds before converting either to floating point. It divides by the f64 at `0x458d50` (one billion), adds whole seconds, returns zero on a nonfinite result and otherwise applies the sign-clearing constant at `0x450180`. The caller at `0x2e08496` receives a double and compares it with 3.5. Both wrapper constants match the rebuilt object's pool byte for byte, including all 16 bytes of the mask.

The initial RELATIVE relocation at `0x64f00f0` points to the clock thunk. The thunk's sole jump resolves to the previously mapped Chrono clock entry at `0x1629690`. Its six-byte body alone cannot settle source ownership. This packet keeps the thunk as supporting evidence. The clock callee in this build is 259 bytes versus 261 in the target. Both body digests are retained. That mismatch prevents an end-to-end clock identity claim.

## Reproduce

Use the repository root, Linux x86-64, rustc 1.95.0 (`59807616e`, LLVM 22.1.2) and Python 3.14.8. The vendored crates.io Chrono 0.4.38 package has archive SHA-256 `a21f936df1771bf62b77f047b726c4625ff2e8aa607c01ec06e5a05bd8463401` and source revision `352a35203a140e2352e5a5be62ba8dfd03b616e1`. The target vendor revision remains unknown. The two normal release builds below use distinct output directories and an initially empty offline registry.

```sh
export CARGO_HOME="$PWD/work/foundation-time-identity/cargo-home"
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
packet=research/work-items/RE-001-node115-foundation-utc-time
for build in a b; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-time-identity/$build"
    cargo +1.95.0 rustc --manifest-path src/node115-base/Cargo.toml --lib --release --offline --locked -- --emit=obj
    python3 "$packet/compare.py" "$CARGO_TARGET_DIR/release/deps" --controls
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --release --offline --locked
```

`records.json` retains the three target bodies, all four object relocations, resolved references, full-body hashes and raw byte differences. `rebuilt.hex` contains only compiler output. Rebuilding in each directory produced the same record and source bytes. No bytes were inserted into the reconstruction and no captured instructions were executed. Flipping the clamp condition, redirecting the duration call by one byte and changing the f64 divisor each fails a distinct check after full-image authentication. The crate tests cover the epoch, truncation, signed fractions and a leap second for which elapsed seconds cannot be obtained by subtracting Unix milliseconds. See [offline results](validation.txt).

The two application conversions account for 278 compared bytes. Existing Chrono dependency windows retain their separate allocation. The complete foundation denominator, clock callee identity, and remaining code and data bindings are open. No full-component gate is requested. The adjacent hour helper still needs a full-body comparison including both error paths.
