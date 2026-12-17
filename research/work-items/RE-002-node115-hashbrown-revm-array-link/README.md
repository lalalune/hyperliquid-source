# RE-002 · Revm table callbacks and array hashing

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 18 build](../RE-002-node115-revm-alloy-wave18-census/)
supplies an 833-byte reserve, two 124-byte callbacks and four 127-byte
array hash functions. These seven existing records rise from 1,522 to
1,589 equal bytes. The independent [array probe](array_probe.rs)
also locates four disjoint full FDEs spanning 508 bytes outside the
#8810 registry. The [comparison](linked-comparison.json) records their
IDs and compiler symbols in `new`, their whole-body hashes and the
outside caller sites. The 11 linked ranges total 2,097 equal bytes.

## Resolving the hash calls

The probe takes addresses of the standard array Hash methods for
three input types with foldhash 0.2.0. The compiler emits a 127-byte
function in each case, with one unsigned length prefix on both paths,
one byte count and one reference to hash_bytes_long. Prefix and
byte count distinguish the two 32-byte specializations.

| Input | Prefix | Byte count | Compatible FDEs |
| --- | ---: | ---: | --- |
| `[u64; 4]` | 4 | 32 | 0x143dd40, 0x24b7080, 0x46ef360, 0x4e623a0 |
| `[u8; 20]` | 20 | 20 | 0x14520d0, 0x24b7000 |
| `[u8; 32]` | 32 | 32 | 0x1452150, 0x24b6f80 |

The u64 probe reproduces the four existing compiler bodies. The
other two methods supply the four new templates. The independent
Wave 18 foldhash section matches one full FDE at 0x1770830 with one
slot at 0x64dfa80. The offset 117 displacement in each of the eight
methods tests that prediction. All eight have separate outside direct
users after excluding the complete eleven-function cohort.

The original nested hash template has a four-element prefix. The
nearest specialization preserving its 32-byte input selects 0x143dd40
for the first callback and 0x1452150 for both reserve and second
callback. All four of the original u64 candidates fail for the latter
two transfers. The remaining helper transfers use the nearest
compatible body. The seed storage and panic pair come from disjoint
functions. All 52 alternate destinations, 23 shifts by eight and
2,097 individual bit mutations fail. Final comparisons use no masks.
The probes establish viable specializations. Exact application types
and the original dependency graph remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. No executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-revm-array-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/array-probe.XXXXXXXX")
git show 187948841a92345f85c6771c61c1c3f9aa089de7:research/byte-windows.json > "$tmp/registry.json"
p=research/work-items/RE-002-node115-revm-alloy-wave18-census/harness
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$p/Cargo.toml" --target-dir "$tmp/build" -j 2
deps="$tmp/build/$target/release/deps"
set -- "$deps"/libfoldhash-*.rlib
test "$#" = 1
rustc +1.95.0 --crate-name array_probe --crate-type lib --edition 2021 -C opt-level=3 \
    -C overflow-checks=yes --target "$target" -L dependency="$deps" --extern foldhash="$1" \
    --emit=obj -o "$tmp/array.o" "$packet/array_probe.rs"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```

The [offline log](offline.log) records both replays.
