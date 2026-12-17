# RE-002. Short Error methods in h2-compatible tables

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Eleven complete .text FDEs match the [compiler output](bodies.bin)
across 25/25 raw bytes. Their source symbols span entire executable
sections without relocations. The 128-bit TypeId differs in all five
tables. Exact h2 version and build identity remain open.

## Evidence

The [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
thinlto_sv1 harness uses Hyper 0.14.32 and h2 0.3.26. The [replay](rebuild.py)
checks both compiler object digests. Hyper codegen unit 11 has an
88-byte h2::Error dispatch table and a reference to its 32-byte
Display table. The Display implementation is in h2 codegen unit 15.
Both tables describe a 40-byte receiver with 8-byte alignment. Their
drop pointers agree and the Display method appears in both tables.

The replay checks every such native pair with a 566-byte Display FDE.
Five pass. Both native and compiler methods have the following slots.

| Offset | Role | FDE length | Comparison |
| ---: | --- | ---: | --- |
| 0 | drop | 52 | agrees outside compiler fields |
| 24 | Debug | 177 | agrees outside compiler fields |
| 32 | Display | 566 | agrees outside compiler fields |
| 48 | source | 3 | raw |
| 56 | type_id | 14 | agrees outside field, different TypeId |
| 64 | description | 13 | agrees outside field, identical string |
| 72 | cause | 3 | raw |
| 80 | provide | 1 | raw |

Two Debug literals, nine Display format strings and the default
description match in full. The [records](records.json) include
the native literal addresses and both sets of bytes. The TypeId
in memory order is `1dfa34e8f85661b9efca8e91fc7fef28` in this build
and `fccaef4d219b50c2c30662e35728e033` on the node. The comparison
establishes compatible dispatch roles. No credit is taken for
the surrounding methods, fields or constants.

The measured tables start at 0x63f93a8, 0x640e738, 0x644e8e8
and 0x6455b78. The last shares a single FDE for source and cause.
The fifth table at 0x645b410 is a cross-check. Its three short
methods at 0x2e856a0, 0x2e8a1a0 and 0x2e856d0 are reserved for
the separate RE-002-node115-tokio-http-raw packet. All eleven
measured entries preserve earlier Wave 20 A rejections. The
replay rejects 200 bit flips and 22 extent changes.

## Offline replay

Use Python 3.14 with pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.
Repeat with a fresh directory. The [offline log](offline.log) covers
both retained compiler roots. No node or probe execution is required.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-h2-error-slots-raw
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/h2-error-slots-raw.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
