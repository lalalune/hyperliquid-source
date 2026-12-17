# RE-002 · Log4rs map insertions and reserve pairs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 6 logger build](../RE-002-node115-rust-vendor-wave6-census/w6_log4rs_chrono_hyper16/)
links three [Wave 2](../RE-002-node115-thinlto-wave2-census/)
insertions to three Wave 6 reserve functions. Both harnesses build
log4rs 1.3.0. All six original body hashes and relocation layouts
survive in the #8801 registry. Every source byte is reproduced by the
Wave 6 build, including the unchanged Wave 2 insertion templates.
The comparison rises from 7,515 to 7,743 equal bytes out of 7,743.

| Insert | Bytes | Reserve | Bytes | Source hash calls |
| --- | ---: | --- | ---: | --- |
| 0x474b620 | 1,085 | 0x4742aa0 | 2,215 | inlined |
| 0x474ba60 | 627 | 0x4743990 | 1,632 | 0x4744490 |
| 0x474bce0 | 588 | 0x4743350 | 1,596 | 0x4744600 |

## Linking evidence

Each pair is selected by the Wave 6 compiler symbol and exactly one
compatible reserve FDE with one GOT slot. The [comparison](linked-comparison.json)
retains the distinct SV1 reserve templates. Two have no target match.
The third has one compatible FDE at 0x4efad70, but its GOT slot fails
the actual insertion. That separate 1,266-byte body is excluded here.

Outside the six measured functions, 46 shuffle instructions select
the same vector address among 25 copies. Other external users select
the overflow message using its paired panic location. The original
Wave 6 version candidate is 0.17.2. These build locations instead
name `/rust/deps/hashbrown-0.16.1/src/raw/mod.rs` line 37 column 40.
The records retain both observations and the distinct compiler symbols.

Direct evidence places 49 fields and raises the count to 7,711. Ten
fields use the closest compatible helper. The hash destinations agree
within each pair. Three cleanup helpers are adjacent in compiler
section order and the target after 16-byte alignment. All 59 fields
are tested by shifting each destination by eight. All 275 alternate
transfers and 7,743 single-bit mutations fail. No final comparison
uses masks. The helper bodies, original dependency graph, crate-wide
and whole-node equivalence are outside this result.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. The Arch Linux OpenSSL 3.6.5 archive supplies build
headers and libraries only. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-log4rs-map-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/logger.XXXXXXXX")
git show b4052542e746287a2cc21df5a01db81d0fee99d7:research/byte-windows.json > "$tmp/registry.json"
p=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
logger=research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_log4rs_chrono_hyper16
target=x86_64-unknown-linux-gnu
archive=/var/cache/pacman/pkg/openssl-3.6.5-1-x86_64.pkg.tar.zst
echo "be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc  $archive" | sha256sum -c -
bsdtar -xf "$archive" -C "$tmp" usr/include usr/lib
OPENSSL_DIR="$tmp/usr" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --locked --offline \
  --target "$target" --manifest-path "$p/Cargo.toml" --target-dir "$tmp/build" -j 2
OPENSSL_DIR="$tmp/usr" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --locked --offline \
  --target "$target" --manifest-path "$logger/Cargo.toml" --target-dir "$tmp/second" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" \
  "$tmp/build/$target/release/deps" "$tmp/second/$target/release/deps"
```

The [offline log](offline.log) records both replays.
