# RE-002. Rust Error slots for HTTP length limits and HTTPS policy

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Six complete `.text` FDEs match [12 compiler bytes](bodies.bin)
with zero relocation fields. Three one-byte provide methods and
three three-byte source/cause methods belong to these two families.
Original build versions and type identities remain unknown.

## Evidence

The [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
thinlto_sv1 probe contains http-body 0.4.6 and hyper-tls 0.5.0.
The [replay](rebuild.py) pins its source, Cargo metadata and four
compiler objects. Error tables in codegen units 01 and 10 provide
the compiler symbols for each slot. Both Display methods come from
separate library objects.

| Debug label | Display text | Native Error tables |
| --- | --- | --- |
| LengthLimitError | length limit exceeded | 0x642fe78 |
| ForceHttpsButUriNotHttps | https required but URI was not https | 0x6400fc0, 0x640a660, 0x6440da8 |

The replay checks each Error and Display pair by receiver layout,
drop slot absence, shared Display method and Debug extent. All
seven compiler methods agree outside their compiler fields in the
four accepted pairs. The [records](records.json) preserve 46
rejected comparisons, the exact Debug and Display labels and
default descriptions, and all four TypeId mismatches. Each
HTTPS policy table points to the same native TypeId.

Offsets 48 and 72 share one method per pair. Offset 80 references
the provide method. The two sites at 0x29f5d90 and 0x29f5de0
are excluded to prevent duplication. Each remaining method
matches an entire unmodified compiler section and retains its
prior Wave 20 A rejection. Replay checks 96 bit flips and
12 extent mutations. The adjacent methods receive no credit.

## Offline replay

Use Python 3.14 with pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.
Repeat with a fresh directory. The [offline log](offline.log) covers
both retained compiler roots. No node or probe execution is required.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-http-limits-policy-errors-raw
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/http-limits-policy-errors-raw.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
