# RE-002 · Vec vectored writes

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline static comparison of `std::io::Write` for `Vec<u8>`. Both [wave 2](../RE-002-node115-thinlto-wave2-census/README.md) caller FDEs now match unmasked. The registry baseline is `ad44ac2fb4e44a55188ce134e288f31c3870ca89`.

| Start | Method | Original equal | Final equal | Shift mismatches |
| --- | --- | ---: | ---: | ---: |
| 0x162c570 | write_vectored | 244 | 262 | 6 |
| 0x162c690 | write_all_vectored | 240 | 258 | 5 |

The two direct matches gain 36 bytes. No trials remain. Moving all ten destinations by eight bytes breaks all ten fields. The partial archive is empty.

## Evidence

1. Check the [sv1 lock](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock), source sections, compiler relocation shape, original hashes and FDE bounds. In the same object a separate 102-byte scalar `write` has one source-compatible FDE at 0x162c7b0. Verify every byte of that already matched writer. Its field at offset 86 binds the same external reserve symbol as the four vector calls to the exact helper at 0x1660680. Resolve the memcpy import and core addition-overflow GOT slot independently.
2. Both compiler sections reference one shared panic location. There are 27 compatible dynamic descriptors for `core/src/iter/traits/accum.rs` line 204, column 1. Require the complete suffix of five contiguous data sections emitted by the same object. Three clap 2.34.0 parser descriptors at 1446:14, 1892:26 and 306:17 match their dynamic pointers, vendored path, length, line and column. The following 32-byte Debug vtable must agree in every file byte and point to a compatible compiler method. This selects 0x6405f68 without reading either measured displacement. All other 26 location choices fail in each method. The comparison retains those 52 wrong operands.
3. Freeze the destination set and apply signed little-endian `S+A-P` to unresolved compiler bytes. Compare the whole caller with no residual masks. No credit for surrounding functions, vtables, complete dependencies or runtime behavior.

## Separate table check

The same scalar writer identifies a single Write table at 0x6405d78. Its 80 file bytes agree with the object and are stored separately. Dynamic RELATIVE addends must also be checked, because the pointer fields are zero in those file bytes. Seven slots name compatible complete compiler sections outside their own relocations, including both vector methods. The eighth, `write_fmt`, is **142 bytes** in the target versus 157 in this object. A different standard library specialization compiled into log4rs reproduces the unresolved body in `node115-cu-w18-1657e50`. This remains an unresolved method and the table does not establish exact trait-object equivalence.

## Replay

Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root. Repeat with a different target directory. Neither the generated executable nor the captured node is executed.

```sh
set -e
packet=research/work-items/RE-002-node115-vectored-write-link
sv=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --manifest-path "$sv/Cargo.toml" --target "$target" --target-dir "$tmp/sv"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/sv/$target/release/deps"
```
