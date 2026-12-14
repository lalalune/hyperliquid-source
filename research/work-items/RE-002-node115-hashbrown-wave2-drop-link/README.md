# RE-002 · Hashbrown raw table destructors from Wave 2

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [SV1 harness](../RE-002-node115-thinlto-std-vendor-census/sv1/)
rebuilds eleven [Wave 2](../RE-002-node115-thinlto-wave2-census/)
destructors. Each compiler template has a single matching FDE after
omitting its declared fixups for candidate search. The final comparison
uses every byte. The linked count rises from 3,424 to 3,619 of 3,619
bytes. The #8801 registry still uses the original compiler bodies for
all eleven. Six other SV1 raw table drops already match and are excluded.

## Evidence for all 49 fields

The 39 import references name allocator, close and unwind functions.
The three indirect helper transfers each have one compatible callee
and slot. Three direct calls are unique, including two recursive
drops. These placements give 3,604 equal bytes. The remaining four
calls select the nearest compatible callee to the caller start.

| Map drop | Callee | Copies | Nearest outside user calls |
| --- | --- | ---: | --- |
| 0x1553290 | FileCounter option at 0x154f850 | 7 | 0x156b100 |
| 0x1553650 | Hyper idle tuple at 0x154f000 | 2 | 0x154f000 |
| 0x2a03860 | Axum MethodRouter at 0x29ef970 | 4 | 0x29ef970 |
| 0x2a0f8c0 | Axum MethodRouter at 0x29ef970 | 4 | 0x29ef970 |

The FileCounter option retains the contrary outside witness.
The nearest user rule fails for that call. All four nearest callee
predictions agree with the native operands. The compiled idle tuple
cleanup spans 361 bytes and fails every target candidate. A separate
[Wave 20](../RE-001-node115-wave20-unattributed-a-census/) archive
contains the 301-byte cleanup under the same type name. The
[comparison](linked-comparison.json) records both source digests,
outside calls and the 55 rejected destinations. Each displacement
shifted by eight fails and 3,619 individual bit mutations fail.
The external helpers receive no coverage here. Whole-library
equivalence and the precise original crate versions remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. The Arch Linux OpenSSL 3.6.5 archive supplies build
headers and libraries only. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-wave2-drop-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/sv1-drop.XXXXXXXX")
git show b4052542e746287a2cc21df5a01db81d0fee99d7:research/byte-windows.json > "$tmp/registry.json"
p=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
wave=research/work-items/RE-001-node115-wave20-unattributed-a-census
target=x86_64-unknown-linux-gnu
archive=/var/cache/pacman/pkg/openssl-3.6.5-1-x86_64.pkg.tar.zst
echo "be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc  $archive" | sha256sum -c -
bsdtar -xf "$archive" -C "$tmp" usr/include usr/lib
OPENSSL_DIR="$tmp/usr" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --locked --offline \
  --target "$target" --manifest-path "$p/Cargo.toml" --target-dir "$tmp/build" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp/build/$target/release/deps"
```

The [offline log](offline.log) records both replays.
