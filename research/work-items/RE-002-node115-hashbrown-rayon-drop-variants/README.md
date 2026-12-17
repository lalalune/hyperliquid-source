# RE-002. Rayon job payload drop layouts

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
w6_rayon_hashbrown_indexmap_alloc release probe uses rayon 1.10.0
and rayon-core 1.12.1. Its two job drop sections improve three
[earlier candidates](../RE-002-i3929-harness-same-extent-census/).
The original crate versions and payload types remain unverified.

| FDE start | Compiler family | Bytes | Changed offsets |
| --- | --- | ---: | --- |
| 0x36cfd90 | StackJob | 302 | 159 |
| 0x36d7530 | StackJob | 302 | 159 |
| 0x36da790 | JobResult | 446 | 159, 303 |

All four earlier discrepancies concern the same size calculation.
The shift of three followed by `lea rsi,[rax+rax*4]` computes
40 times the count in the low 64 bits. The previous probe used
`lea rsi,[rax+rax*2]`, computing 24 times the count. The scale
byte changes from 0x40 to 0x80. The [records](records.json)
retain both object hashes, changed offsets, symbols and earlier
measurements. The [bytes](bodies.bin) are complete compiler
STT_FUNC sections with the original zero relocation placeholders.

Raw agreement grows from 994 to 998 of 1,050 bytes. All 998 bytes
outside the 13 unresolved four-byte fields agree. Zero complete
FDEs are byte-for-byte equal. The [rebuild](rebuild.py) checks
input and archive digests, full FDE extents, matching job families,
unchanged relocation offsets, widths, kinds and addends. Flipping
any byte's low bit outside a field or removing any one field defeats
qualification. No node or probe execution is required.

## Offline proof

The [log](offline.log) records two separate sets of compiler outputs.
Use Rust 1.95.0 on Linux x86-64 with Python 3.14 and pyelftools 0.33. Repeat the commands in a fresh directory per run.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-rayon-drop-variants
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/rayon-drop-variants.XXXXXXXX")
h=w6_rayon_hashbrown_indexmap_alloc
CARGO_TARGET_DIR="$build/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/$h/Cargo.toml" --release --locked --offline
python3 -B "$d/rebuild.py" "$build"
```
