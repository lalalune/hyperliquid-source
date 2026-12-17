# RE-002. Error dispatch methods

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
thinlto_sv1 probe uses anyhow 1.0.86 and Hyper 0.14.32. Five
complete STT_FUNC sections supply three distinct byte sequences
without any relocations. These match 32 complete .text FDEs and
544/544 [bytes](bodies.bin). The original versions and concrete
receiver types remain unverified.

| Compiler role | Table offset | FDEs | Bytes each |
| --- | ---: | ---: | ---: |
| anyhow ErrorImpl Display | 32 | 8 | 23 |
| anyhow ErrorImpl source | 48 | 8 | 14 |
| core Error cause, anyhow layout | 72 | 8 | 14 |
| Hyper Error source | 48 | 5 | 17 |
| core Error cause, Hyper layout | 72 | 3 | 17 |

The [rebuild](rebuild.py) checks every equal-size FDE and extracts
the Error tables from each release object. The cause and source
compiler sections within each layout are identical. Their distinct
slot offsets distinguish those roles in 52 native tables.
All source and cause addresses have stable roles across those tables.
For every table, the nested Display receiver size, alignment, drop
pointer and formatting method agree with the outer Error table.
The adjacent type_id, description and provide lengths are 14, 13
and 1 in every table.

The 46 anyhow-compatible tables include 21 receivers of size 64
absent from the compiler examples. The six Hyper-compatible tables
have 8-byte receivers, with drop lengths 179 or 208 against 220
in this compiler object. These differences remain visible in the
[records](records.json). Only the listed method comparisons are
credited. Twenty earlier Wave 20 no-tier rejections are preserved.
The independent dispatch checks provide new support for these
short functions. No vtable equality is claimed.

All 4,352 individual bit changes and 64 length changes fail.
No captured node or probe execution is needed.

## Offline proof

The [log](offline.log) records two separate sets of compiler outputs.
Use Rust 1.95.0 on Linux x86-64 with Python 3.14 and pyelftools 0.33. Repeat the commands in a fresh directory per run.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-error-dispatch-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/error-dispatch-raw.XXXXXXXX")
h=thinlto_sv1
CARGO_TARGET_DIR="$build/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/$h/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$d/rebuild.py" "$build"
```
