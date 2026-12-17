# RE-002. CallInput drop dispatch

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 2 harness](../RE-002-node115-thinlto-wave2-census/w2b/)
uses revm-interpreter 37.0.3. Its post-ThinLTO compiler object
emits a 30-byte rust-core drop_in_place specialization for CallInput
with no relocation. The complete .text FDEs at 0x2ca45b0 and 0x3d12bd0
both match the [unmodified compiler bytes](bodies.bin). These are
60/60 equal bytes in two distinct intervals.

The [earlier comparison](../RE-002-node115-hashbrown-writer-dispatch-raw/)
excluded both from a MapErr dispatch table. The [records](records.json)
preserve those failed layouts and the earlier Wave 20 no-tier result.
CallInput has its own dispatch evidence. The compiler table points to
the drop symbol at offset zero and Debug at offset 24. PC32 references
in that Debug section identify Bytes and SharedBuffer. Both target
tables have the same 32-byte receiver size and 8-byte alignment. The
method at offset 24 in each table tests the first receiver word and
branches past the Bytes formatter to SharedBuffer when that word is
zero. The drop helper also skips the inner destructor for zero.

| Drop | Table | Debug | Bytes label | SharedBuffer label |
| --- | --- | --- | --- | --- |
| 0x2ca45b0 | 0x644f400 | 0x2cebd80 | 0x60f812 | 0x60f817 |
| 0x3d12bd0 | 0x6479788 | 0x3d39150 | 0x7bc627 | 0x7bc62c |

The [zforks Wave 2 evidence](../RE-002-node115-zforks-wave2-byte-matches/)
also identifies 0x3d39150. The compiler Debug body is 581 bytes,
while the target Debug methods have 732 and 498 bytes. Those methods
support the dispatch identity and receive no new coverage. The
original dependency version remains uncertain.

The [replay](rebuild.py) retains two other equal-byte FDEs as negative
controls. The 0x1469f30 drop table has MapErr methods and the
0x38ff030 drop has an 88-byte receiver. Neither provides both expected
variant labels. All 960 single-bit changes and eight extent changes
fail. No node or compiled probe is run.

## Offline proof

The [log](offline.log) compares two independent release object roots.
Use rustc 1.95.0, pyelftools 0.33 and Capstone 5.0.7 on Linux x86-64.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-callinput-raw
m=research/work-items/RE-002-node115-thinlto-wave2-census/w2b/Cargo.toml
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for run in one two; do
    build=$(mktemp -d "$PWD/work/callinput-$run.XXXXXXXX")
    RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$build" \
      cargo +1.95.0 build --locked --offline --release \
      --target x86_64-unknown-linux-gnu --manifest-path "$m"
    python3 -B "$d/rebuild.py" "$build"
done
```
