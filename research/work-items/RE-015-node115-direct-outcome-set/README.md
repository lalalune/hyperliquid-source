# Direct outcome-set bytes in the two ordinary layouts

RE-015 / HL115-089. Target Linux x86-64 node #115, ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are linked virtual addresses. The [original outcome-set reconstruction](../risk-outcome-record-set-115/README.md) implements the buffered record family. The [direct writer modes](../RE-015-node115-risk-outcome-writer-modes/README.md) identify the first direct writer's header, fields and two opaque child calls. The new scope begins at the direct set count and ends after writing the final child's bytes. Source baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

| Copy | Set wrapper | Row writer | Name/description pair | Sides pair |
| --- | --- | --- | --- | --- |
| 226 | 0x2271480 | 0x28ffab0 | 0x22e6fc0 | 0x2276c90 |
| 419 | 0x41a5a00 | 0x44b81c0 | 0x3675b90 | 0x419e5f0 |
| 52f | 0x52fc050 | 0x50c0580 | inlined at 0x50c06db | 0x52f3ba0 |

For ordinary wrapper names, a null tree contributes count zero. A non-null tree supplies its descriptor count. A nonzero high half of this count selects buffering. The direct branch writes a MessagePack array header, then passes each successful iterator result to the matching direct row writer, preserving the iterator order. The three count encoders use fixarray through 15, array16 through 65535, and array32 above that, with multi-byte counts big-endian. The Rust API starts with the already ordered rows. It does not reconstruct physical tree pointers or impose a new order.

In the direct row writer, +0xb selects the layout. The public API exposes 0 (five-element array) and 1 (five-entry map). Names, integer and strings retain the order and scalar encoding of the earlier writer. The name/description child reads two pointer/length pairs 24 bytes apart and emits two MessagePack strings in an array of length two. The sides child receives the row at +0x60 and a seven-byte wrapper name. On the third copy its +0xc mode 2 selects the generic array header, while the other ordinary path writes 0x92 directly. In the first two copies the corresponding paths share the generic writer. The ordinary finish sentinel returns success without appending bytes. The result contains nested arrays in named mode as well. The verifier checks the ELF literal bytes for all five keys in all three row writers.

## Reproduce

From the repository root, use Python with Capstone 5.0.7 (x86-64 Intel syntax) and Python MessagePack 1.1.2. The reference also recognizes the same version vendored in pip.

```sh
python3 -B research/work-items/RE-015-node115-direct-outcome-set/verify.py
python3 -B research/work-items/RE-015-node115-direct-outcome-set/reference.py
cargo test --locked --offline --manifest-path src/node115-outcome-record-msgpack/Cargo.toml
```

[Captured output](offline-log.txt) includes full byte comparisons for two dissimilar rows in all three copies and both layouts, swapped order, output lengths through 65,536 rows, and an unsupported string in the second row. The expected streams come from an independent MessagePack packer. This is source-owned encoding of successful direct writes. It excludes writer failures, the reserved extension wrapper, counts beyond u32, and nonordinary struct modes. It preserves the existing host bound on strings of 65,536 bytes and above. A future consumer can supply iterator output from a separately verified physical descriptor.
