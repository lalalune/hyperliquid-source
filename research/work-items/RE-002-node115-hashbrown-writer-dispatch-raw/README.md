# RE-002. Writer, policy and HTTP dispatch methods

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
thinlto_sv1 release probe uses log4rs 1.3.0, axum-core 0.3.4 and
http-body 0.4.6. Eleven compatible complete .text FDEs match
184/184 [bytes](bodies.bin) from STT_FUNC sections without any
relocations. The original versions and concrete types remain unknown.

| Compiler family | Table offset | FDEs | Bytes each |
| --- | ---: | ---: | ---: |
| log4rs SizeTrigger trigger | 32 | 1 | 18 |
| log4rs CompoundPolicy is_pre_process | 40 | 1 | 13 |
| log4rs writer flush | 48 | 3 | 13 |
| log4rs writer set_style | 80 | 3 | 16 |
| http-body MapErr size_hint | 48 | 2 | 18 |
| MapErr Full Bytes compatible drop | 0 | 1 | 30 |

The [rebuild](rebuild.py) compares complete compiler sections
against all equal-size FDEs. A second check uses each object's
dispatch relocations, receiver size and alignment, neighboring
FDE lengths for compiler symbols carrying a size, and presence of
a drop slot. The [records](records.json) retain rejected layouts.
All three writer tables pair the two expected methods. CompoundPolicy
shares its bytes with an UnsyncBoxBody method, while only the policy
table from these probes supports the observed receiver and slot.

The 30-byte drop also matches at 0x2ca45b0, 0x38ff030 and 0x3d12bd0,
where receiver or neighboring slot evidence fails. All three remain
excluded. The comparisons preserve five earlier Wave 20 no-tier
rejections across the candidates and controls. The replay rejects
all 2,192 individual bit changes and 28 extent changes, including
the three excluded methods. No node or probe execution is needed.

## Offline proof

The [log](offline.log) records two separate sets of compiler outputs.
Use Rust 1.95.0 on Linux x86-64 with Python 3.14 and pyelftools 0.33. Repeat the commands in a fresh directory per run.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-writer-dispatch-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/writer-dispatch-raw.XXXXXXXX")
h=thinlto_sv1
CARGO_TARGET_DIR="$build/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/$h/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$d/rebuild.py" "$build"
```
