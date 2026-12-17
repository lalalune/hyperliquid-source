# RE-002. Vec BufMut dispatch pairs

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
thinlto_w2b compiler sections match 28 complete .text FDEs, 462/462
[bytes](bodies.bin) with zero relocations and no normalization.
The probe locks bytes 1.11.1. The exact original version remains unknown.

The 15-byte Vec<u8> BufMut::remaining_mut layout XORs the length
at receiver offset 16 with 0x7fffffffffffffff. The 18-byte
BufMut::has_remaining_mut layout compares that length with the
same bound and returns inequality. The [rebuild](rebuild.py)
extracts both complete STT_FUNC sections directly from their
release object and compares all equal-size FDEs.

Both comparisons yield 14 exact matches. The same object's anonymous
dispatch table independently fixes offsets 24 and 40 for these methods.
All 14 native pairs follow these offsets in .data.rel.ro with RELATIVE
entries and the same 24-byte receiver size and 8-byte alignment.
The [records](records.json) include every slot in each table.
All 630 referenced FDE lengths agree with the compiler slots.

The compiler coalesces the methods at offsets 288, 296, 312 and 320.
Two tables at 0x640cc30 and 0x64108b8 split that group into two pairs.
These differences are preserved. No other table entries are credited.
The previous Wave 20 census retained 22 no-tier rejections among the
28 starts. All 22 rejections remain pinned and checked. The independent
slot and layout checks provide additional evidence for these short methods.

The verifier rejects all 3,696 individual bit changes and 56 length
changes. No captured node or probe execution is needed.

## Offline proof

The [log](offline.log) records two separate sets of compiler outputs.
Use Rust 1.95.0 on Linux x86-64 with Python 3.14 and pyelftools 0.33. Repeat the commands in a fresh directory per run.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-bufmut-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/bufmut-raw.XXXXXXXX")
h=thinlto_w2b
CARGO_TARGET_DIR="$build/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/$h/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$d/rebuild.py" "$build"
```
