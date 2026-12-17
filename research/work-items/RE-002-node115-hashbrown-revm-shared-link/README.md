# RE-002 · Shared helper placements for Wave 3 hashbrown

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 3 revm harness](../RE-002-node115-thinlto-wave3-census/w3_revm41/)
reproduces seven original compiler templates from #8801. Placing
57 fields raises the raw equal count from 4,550 to 4,745 of 4,745
bytes. Direct placements account for 4,675 equal bytes. The final
comparison covers every byte of each FDE without a mask.

| Origin | Start | Original | Linked | Independent placement evidence |
| --- | --- | ---: | ---: | --- |
| alloy-trie | 0x14536c0 | 1,594 | 1,664 | Adjacent sections bound a callback |
| jsonrpsee-core | 0x2f19c10 | 357 | 381 | Local switch and four external Arc slots |
| revm-database | 0x5be4500 | 358 | 374 | Shared slow drop |
| revm-database | 0x5be54c0 | 559 | 580 | Shared slow drop and reserve hash |
| revm-handler | 0x5be7f90 | 458 | 490 | Two slow drops through the same slot |
| revm-precompile | 0x5c06630 | 492 | 505 | 20-byte reserve and its array hash |
| revm-precompile | 0x5c06830 | 732 | 751 | 80-byte reserve and its array hash |

## Ambiguities and rejected variants

The 25-byte FnOnce compiler body fails all compatible locations.
Sections 3, 5 and 6 locate the swap and both cleanup helpers.
Aligning the end of the first to 16 bytes locates section 4 at
0x1453580, a 22-byte tail call. Its end aligns to section 5.
The user of that callback also calls the nearest compatible
106-byte key hash twice.

The four local branches select only the switch table at 0x644694.
Four distinct Arc names alias a 152-byte function. The outside
functions at 0x29f10f0, 0x2f1bce0 and 0x2f1bff0 independently agree
on the same four slot assignments for these names.

The 256-byte revm-bytecode Arc slow drop has no compatible target.
The nearest of nine 95-byte cleanups at 0x5be7e00 references that
symbol at offset 33. It selects the slot at 0x64e4fa8 and a
273-byte helper. Four independent transfers in the measured callers
agree. The [database reserve](../RE-002-node115-hashbrown-revm-context-link/)
at 0x5be4680 references the identical array hash symbol and selects
0x5be57d0.

The two local precompile reserve variants of 1,296 and 1,513
bytes have no match. The two nearest registered reserves at
0x5c06b20 and 0x5c06f50 use different entry widths. The 20-byte
layout uses five times the index scaled by four. The 80-byte
layout shifts the product left by four. The corresponding reserve
helpers both call 0x5c394a0. Each insertion agrees on its reserve
slot and this shared array hash.

The [comparison](linked-comparison.json) includes the rejected
variants. All 183 alternate destinations, 57 shifts by eight and
4,745 individual bit mutations fail. These results establish the
seven callers alone. They give no new credit to the outside
functions and leave the original build graph unresolved.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. The Arch Linux OpenSSL 3.6.5 archive supplies build
headers and libraries only. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-revm-shared-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/revm-shared.XXXXXXXX")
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
