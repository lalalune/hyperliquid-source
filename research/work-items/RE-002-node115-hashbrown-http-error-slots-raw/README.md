# RE-002. Rust Error slots for HTTP failures

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Eight complete .text FDEs match 20/20 [compiler bytes](bodies.bin).
The compiler symbols span their corresponding executable sections
and have no relocations. Seven dispatch table pairs support the
method assignments. Their TypeId data differ from the compiler
values. The original crate version remains open.

| Receiver | Native Error table | Debug length | Display length |
| --- | --- | ---: | ---: |
| InvalidStatusCode | 0x6453838 | 25 | 25 |
| InvalidMethod | 0x64538b0 | 25 | 25 |
| InvalidUri | 0x6453928 | 293 | 40 |
| InvalidUriParts | 0x64539a0 | 293 | 40 |
| InvalidHeaderName | 0x6453a18 | 25 | 25 |
| InvalidHeaderValue | 0x6453a90 | 25 | 25 |
| MaxSizeReached | 0x6453b08 | 25 | 25 |

## Evidence

The [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
thinlto_sv1 probe contains http 0.2.12. The [replay](rebuild.py)
pins five object files. Error table references in codegen unit 2
identify methods emitted there and in units 1, 4, 5 and 8. The
Error and Display tables agree on receiver layout, drop slot
absence and the shared Display method.

The replay checks every native pair with matching Debug extent
and receiver layout. All seven methods per pair agree outside
their compiler fields. The short methods at offsets 48, 72 and
80 agree in full. Each Debug name identifies the exact receiver
spelling. Five Display methods use a constant string and the two
URI variants use a dynamic lookup. The [records](records.json)
retain the seven Debug names, five fixed Display strings and
seven default descriptions. They also preserve each 128-bit
TypeId mismatch and 122 rejected pair comparisons. Each
compiler receiver has one accepted native counterpart.

Six three-byte source or cause methods and two one-byte provide
methods remain after deduplicating shared entries. All eight
retain the corresponding Wave 20 A rejection. No surrounding
method receives credit. The replay rejects 160 individual bit
changes and 16 extent mutations.

## Offline replay

Use Python 3.14 with pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.
Repeat with a fresh directory. The [offline log](offline.log) covers
both retained compiler roots. No node or probe execution is required.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-http-error-slots-raw
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/http-error-slots-raw.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
