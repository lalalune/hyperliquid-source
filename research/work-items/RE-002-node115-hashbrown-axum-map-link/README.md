# RE-002 · Axum map insertion and hashbrown reserve

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

These are the final two partial hashbrown functions in the
[Wave 19 harness](../RE-002-node115-unmined-crates-wave19-census/harness/).
The compiler bytes and relocation layouts agree with the original
census and #8810 registry. Ten complete drops are excluded.
Placing all 21 fields raises the equal count from 2,590 to 2,673 of
2,673 bytes with no mask.

| Operation | Start | Original | Linked | Key hash |
| --- | --- | ---: | ---: | --- |
| insert | 0x2a32ca0 | 528 | 563 | 0x2ac96f0 |
| reserve_rehash | 0x4efe670 | 2,062 | 2,110 | 0x4e52b00 |

The insertion references the reserve through its single compatible
function and GOT entry. Each caller uses the nearest matching
340-byte key hash among five choices. The data references include
a shuffle mask with 48 outside witnesses, the control vector and
the panic message. The descriptor names the sysroot hashbrown
0.16.1 source at line 37, column 40. The Wave 19 attribution to
0.17.2 is preserved. This does not settle the original dependency graph.

## Helper variants

The insertion's 430-byte endpoint drop fails all target FDEs. The
[Wave 20](../RE-001-node115-wave20-unattributed-a-census/) compiler
archive supplies a separate 147-byte endpoint drop with four
compatible copies. Predict the nearest one at 0x29f3180. The
reserve's 457-byte allocation function matches 0x5cc1dd0. The
nearest previously matched allocation function spans 428 bytes at
0x4ef94a0. Three independent nearby callers use that address.

The [report](linked-comparison.json) records both variants. The two
calls agree with the predictions, without establishing type identity
or giving these helpers new coverage. All 48 alternative destinations,
21 displacement shifts and 2,673 single-bit mutations fail. The
comparison covers only the two complete FDEs above.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. The Arch Linux OpenSSL 3.6.5 archive supplies build
headers and libraries only. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-axum-map-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w19-axum.XXXXXXXX")
git show 187948841a92345f85c6771c61c1c3f9aa089de7:research/byte-windows.json > "$tmp/registry.json"
p=research/work-items/RE-002-node115-unmined-crates-wave19-census/harness
wave=research/work-items/RE-001-node115-wave20-unattributed-a-census
target=x86_64-unknown-linux-gnu
archive=/var/cache/pacman/pkg/openssl-3.6.5-1-x86_64.pkg.tar.zst
echo "be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc  $archive" | sha256sum -c -
bsdtar -xf "$archive" -C "$tmp" usr/include usr/lib
OPENSSL_DIR="$tmp/usr" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --locked --offline \
  --target "$target" --manifest-path "$p/Cargo.toml" --target-dir "$tmp/build" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.
