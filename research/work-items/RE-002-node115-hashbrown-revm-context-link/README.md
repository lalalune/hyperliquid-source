# RE-002 · Revm 41 hashbrown table operations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 3 harness](../RE-002-node115-thinlto-wave3-census/w3_revm41/)
rebuilds fourteen registered FDEs. Placing 91 fields raises the equal
count from 8,595 to 8,894 of 8,894 bytes. Each original compiler
body remains unchanged in the #8801 baseline.

The rehash_in_place symbol names two different specializations.
The database member has 654 bytes. The context interface member
has 807 bytes and reproduces 0x5be0cb0. The [report](linked-comparison.json)
keeps both digests. The compiler's two database entry methods
independently name the 1,085 and 1,094-byte reserves, each with one
compatible FDE and GOT slot.

## Pairing the callbacks

Three outside callbacks have identical compiler layouts. Each
references the [same foldhash storage](../RE-002-node115-hashbrown-seed-link/)
and calls a different array hash. An independent array hash call
in each reserve constrains the available choices. Where two agree
in layout, choose the nearest compatible callback. The fourth
callback has its own unique FDE. Its array hash is the remaining
188-byte candidate after excluding those taken by the outside
callbacks. Both the reserve and callback test this same destination.

| Reserve | Callback | Nested array hash |
| --- | --- | --- |
| 0x5be12a0 | 0x5be1ba0 | 0x5be2d40 |
| 0x5be16e0 | 0x5be1b20 | 0x5be2e00 |
| 0x5be4ac0 | 0x5be5340 | 0x5be5710 |
| 0x5be4680 | 0x5be5440 | 0x5be57d0 |

Seventy direct placements give 8,835 equal bytes. Nine fields
use the pairing above. Twelve other helper calls choose the closest
compatible FDE. The initializer, generator, panic descriptor and
overflow message are independently resolved outside the fourteen
ranges. All 136 alternate destinations, 91 displacement shifts
by eight and 8,894 single-bit mutations fail. No masks are applied
in final comparisons. Only measured functions receive credit. These
matches do not establish the original graph or crate-wide equivalence.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. The Arch Linux OpenSSL 3.6.5 archive supplies build
headers and libraries only. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-revm-context-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/revm-tables.XXXXXXXX")
git show b4052542e746287a2cc21df5a01db81d0fee99d7:research/byte-windows.json > "$tmp/registry.json"
p=research/work-items/RE-002-node115-thinlto-wave3-census/w3_revm41
target=x86_64-unknown-linux-gnu
archive=/var/cache/pacman/pkg/openssl-3.6.5-1-x86_64.pkg.tar.zst
echo "be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc  $archive" | sha256sum -c -
bsdtar -xf "$archive" -C "$tmp" usr/include usr/lib
OPENSSL_DIR="$tmp/usr" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --locked --offline \
  --target "$target" --manifest-path "$p/Cargo.toml" --target-dir "$tmp/build" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/$target/release/deps"
```

The [offline log](offline.log) records both replays.
