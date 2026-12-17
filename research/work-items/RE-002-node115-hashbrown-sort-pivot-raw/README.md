# RE-002. Recursive median for a 24-byte key sort

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

One complete .text FDE at 0x4e666a0..0x4e66786 agrees in all
230 bytes with [median3_rec](bodies.bin) from the [insertion sort
probe](../RE-002-node115-hashbrown-insertion-order-raw/rows.rs).
All 230-byte .text FDEs were checked. The single codegen unit emits
the three recursive calls directly at offsets 56, 78 and 104.
There are no relocations or masks. The [proof](records.json)
preserves the complete symbol, caller hash and alternative methods.

The probe uses a descending unsigned 32-bit key at offset 8 and
an ascending unsigned 64-bit key at offset 0. An outside call at
0x4e9de43 comes from the 0x4e9dd50 stable quicksort FDE. Its earlier
[census](../RE-002-node115-sysroot-residual-census/) identifies
an R12 key with the same ordering. The rebuild verifies the census,
harness, caller extent, hash, original relocation and actual branch
destination separately. This does not identify the original Rust
record type or reproduce the caller in full.

The seven [alternative sections](alternatives.bin) include two
equal-length controls. A signed primary key agrees in 227 bytes
and ascending keys agree in 225. Reversing field priority gives
232 bytes. The four-unit builds all give 256 bytes with three
unresolved recursive relocations apiece. Unequal lengths receive
no aligned scores. Every single-bit change and both extent changes
fail the full comparison. No node or compiled probe is executed.

## Offline proof

The [log](offline.log) records two independent object roots.
Use Linux x86-64 with rustc 1.95.0, pyelftools 0.33 and Capstone 5.0.7.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-insertion-order-raw
d=research/work-items/RE-002-node115-hashbrown-sort-pivot-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for run in one two; do
    build=$(mktemp -d "$PWD/work/pivot-$run.XXXXXXXX")
    python3 -B "$p/rebuild.py" "$build"
    python3 -B "$d/rebuild.py" "$build"
done
```
