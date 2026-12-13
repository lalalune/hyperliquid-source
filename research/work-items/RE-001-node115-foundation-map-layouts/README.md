# RE-001 L1 map default values and lazy insertion

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with the integrated map changes. The question is which remaining references to `base/src/l1_map/entry.rs:64:17` can be reproduced through the public Entry API.

| Exact FDE start | Raw bytes equal | Observation and layout interpretation |
| --- | ---: | --- |
| `0x3f14ff0` | 338/357 | Two 64-bit tags of 2 at offsets 0 and 40. A pair of three-variant values or nested options produces these stores. The ring stride is 88. |
| `0x3f16e60` | 244/263 | The empty value writes byte 2 at offset 20 of a 22-byte row. Both optional pair layouts in the replay satisfy that instruction and the two-byte tree stride. |
| `0x3f170d0` | 237/256 | The tree call gets zero in xmm0. The deque gets eight zero bytes at offset 24 after a 20-byte key. This supports an f64 default. |
| `0x3f174c0` | 342/361 | The entry tests a byte against 3 and 2. The 21-byte key is compatible with 20 bytes followed by a Boolean. The ring stores an eight-byte zero at offset 24. |
| `0x3f18e50` | 296/315 | On a miss the function reads a pointer at offset 16 of the second argument and copies one word through it to offset 16 of a zero-prefixed three-word value. The occupied branch skips this read. |

The first four bodies use `or_default`. The fifth uses the integrated `or_insert_with` with a by-value closure. A caller taking an input reference had the same size and eight differing instruction bytes at offsets 38–40 and 43–47. Retaining the actual method pointer for the closure recovered the instruction order. The input prefix is opaque. The original type names, meaning of the fields and exact generic spelling remain unknown.

The [records](records.json) bind all 1,552 bytes to complete target FDEs and production symbols. 1,457 bytes agree directly. The only masks are the five four-byte object relocations per method, comprising two PLT32 calls, two PC32 data references and one GOTPCREL handler. All five messages resolve to `Out of bounds access` at `0x7c624d`, and the expect slot resolves to `0x1680bd0`. The compiler source paths and coordinates differ from the linked locations. All ten collection helper bodies differ in size. No helper or full-component identity credit follows from these matches.

## Offline replay

Run from the repository root with rustc 1.95.0. The compiler uses local locked dependencies. The verifier checks the full artifact hash, FDE bounds, source relocation fields and linked operands, and rejects changes to an opcode, a literal reference and a panic slot. The library test checks lazy behavior in both representations. See the [validation log](validation.txt).

```sh
packet=research/work-items/RE-001-node115-foundation-map-layouts
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
for build in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/final-$build"
    cargo +1.95.0 rustc --manifest-path src/node115-base/Cargo.toml --lib --release --offline --locked -- --emit=obj
    rustc +1.95.0 --crate-name roots --crate-type=lib --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=1 --emit=obj -o "$CARGO_TARGET_DIR/layouts.o" \
        -L "dependency=$CARGO_TARGET_DIR/release/deps" \
        --extern "node115_base=$CARGO_TARGET_DIR/release/libnode115_base.rlib" "$packet/roots.rs"
    python3 "$packet/verify.py" "$CARGO_TARGET_DIR/layouts.o"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```
