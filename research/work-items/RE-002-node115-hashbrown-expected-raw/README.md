# RE-002. Serde Expected formatter

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Three [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
harnesses produce identical relocation-free 24-byte STT_FUNC
sections for Expected::fmt. The thinlto_sv1 lock uses serde
1.0.217. The thinlto_sv2 and thinlto_w2b locks use serde_core
1.0.228. All three [compiler outputs](bodies.bin) agree byte
for byte with the complete .text FDEs at 0x21d5f00, 0x3b5f020
and 0x57a7060. The bytes do not distinguish the crate revisions.

The [rebuild](rebuild.py) checks each compiler object for a
32-byte table with no drop pointer, 32-byte receiver size,
alignment 8 and its sole method at offset 24. The [records](records.json)
show the same layout at five native RELATIVE references. The body
loads two words at receiver offsets 16 and 24 and tail-calls the
formatter's method at offset 24. The earlier Wave 20 no-tier
rejection at 0x21d5f00 remains pinned. The three compiler tables
and five native references provide independent support for the
short method. Original caller types remain unknown.

All 576 single-bit changes and six extent changes fail. No captured
node or probe execution is needed.

## Offline proof

The [log](offline.log) records two separate sets of compiler outputs.
Use Rust 1.95.0 on Linux x86-64 with Python 3.14 and pyelftools 0.33. Repeat the commands in a fresh directory per run.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-expected-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/expected-raw.XXXXXXXX")
for h in thinlto_sv1 thinlto_sv2 thinlto_w2b; do
    CARGO_TARGET_DIR="$build/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --manifest-path "$p/harness/$h/Cargo.toml" --release --locked --offline \
        --target x86_64-unknown-linux-gnu
done
python3 -B "$d/rebuild.py" "$build"
```
