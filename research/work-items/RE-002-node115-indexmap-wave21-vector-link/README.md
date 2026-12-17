# RE-002 · Wave 21 recursive and aggregate map drops

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The final two partial IndexMap FDEs from the
[Wave 21 census](../RE-002-node115-indexmap-hashbrown-wave21-census/)
share one 147-byte compiler template. Their direct import and panic
references improve equality from 234 to 266 bytes. Four source
locations and four vector cleanup transfers close all 294 bytes.
Neither vector's element stride matches the compiler's 112 bytes.
Only the two measured outer functions receive coverage.

## Recursive path

Exclude both FDEs. A direct tail jump from 0x2309610 reaches
0x22f96e0. This outside parent also calls itself twice. Two
other functions each call that parent twice. Only one common
caller of these users both advances by 104 bytes and scales
capacity by 104 twice. Both transfers to 0x22fd3d0 agree.

Earlier [recursive map evidence](../RE-002-node115-indexmap-recursive-link/)
used 0x22f96e0 as an outside witness for another function.
This replay derives its vector address independently from the
incoming tail jump, the two double users and their common caller.
It does not read the earlier linked result.

## Aggregate path

Two separate 1,078-byte callers at 0x22fb890 and 0x2315540
pass the field at offset 56 to 0x230c960. Each also passes the
same field twice to 0x22fe740, where the vector cleanup advances
by 160 bytes and releases capacity with two matching size
calculations. Use this helper for both transfers.

The [report](linked-comparison.json) records the incoming sites,
cleanup relationships and descriptor witnesses. The controls reject
32 alternative destinations, 16 eight-byte shifts and 294 individual
bit changes. All final comparisons are unmasked. Payload names,
the two vector bodies and full linkage remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave21-vector-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/wave21-vector.XXXXXXXX")
git show 2049bc1c05269b34d61cfe7ca904ba3a111aba79:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/mix/Cargo.toml" \
    -p hl_w21_ihb_bin_mix_t \
    --target-dir "$tmp/mix" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.
