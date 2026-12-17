# RE-002. B-tree iteration and shared slice sorting

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [rebuild](rebuild.py) extracts 35 STT_FUNC definitions from
eight release objects in three [sysroot residual](../RE-002-node115-sysroot-residual-census/)
harnesses. The definitions yield 25 distinct bodies without
relocations. Their full unmodified [compiler bytes](bodies.bin)
equal 42 complete .text FDEs, 13,787/13,787 bytes. No normalization
or linker placement is used.

| Family | FDEs | Bytes |
| --- | ---: | ---: |
| alloc B-tree DedupSortedIter::next | 15 | 6,828 |
| core insertion_sort_shift_left | 15 | 2,767 |
| core median3_rec | 10 | 1,924 |
| core sort4_stable | 1 | 1,424 |
| core insert_tail | 1 | 844 |

The earlier census pursued references to panic locations. This
[selection](selection.json) instead compares complete compiler
sections without outgoing references and checks 65 incoming
direct calls. Every match has a caller in a separate FDE.
All 41 calls whose callers appear in the previous census also
match its target hash, extent and original call field geometry.
The earlier residual verdict for quicksort at 0x4eb9c60 remains
undetermined. Its call into the reproduced median3_rec at
0x4e67900 corroborates that callee only.

Each selected compiler definition is matched against every .text
FDE of equal length. The [records](records.json) preserve all
resulting starts, compiler aliases, caller sites, per-body digests
and matching earlier call fields. The rsc_a_bp probe includes
derived layout stand-ins. Agreement on the library bodies leaves
the original key, element and comparator types unverified.
All 110,296 individual bit changes and 84 extent changes fail.

## Offline proof

The [log](offline.log) records two independent sets of compiler
outputs. No captured node or probe execution is required. Use
Rust 1.95.0 on Linux x86-64 with Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Repeat in a fresh build directory each time.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-sysroot-sort-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-002-node115-sysroot-residual-census
mkdir -p work
build=$(mktemp -d "$PWD/work/sysroot-sort-raw.XXXXXXXX")
for h in rsc_a_bp rsc_c_qp1 rsc_c_qp2; do
    CARGO_TARGET_DIR="$build/$h" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
        cargo +1.95.0 build --manifest-path "$p/harnesses/$h/Cargo.toml" \
        --release --locked --offline --target x86_64-unknown-linux-gnu
done
python3 -B "$d/rebuild.py" "$build"
```
