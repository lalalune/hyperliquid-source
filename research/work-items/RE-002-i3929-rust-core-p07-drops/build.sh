set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1; rm -rf "$OUT"; mkdir -p "$OUT"; cp "$HERE/drops.rs" "$OUT/drops.rs"
cd "$OUT"
rustc +1.95.0 --edition 2021 --crate-type bin --crate-name drops -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 -Csave-temps -Clinker=/bin/true -Awarnings --out-dir . drops.rs
find . -maxdepth 1 -type f ! -name "drops.drops.*.rcgu.o" ! -name drops.rs -delete
find . -maxdepth 1 -mindepth 1 -type d -exec rm -rf {} +
sha256sum drops.drops.*.rcgu.o
: drops_cgu4.rs is built with the same flags and codegen-units 4, into OUT/cgu4
mkdir cgu4; cp "$HERE/drops_cgu4.rs" cgu4/drops_cgu4.rs
cd cgu4
rustc +1.95.0 --edition 2021 --crate-type bin --crate-name drops -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=4 -Csave-temps -Clinker=/bin/true -Awarnings --out-dir . drops_cgu4.rs
find . -maxdepth 1 -type f ! -name "drops.drops.*.rcgu.o" ! -name drops_cgu4.rs -delete
find . -maxdepth 1 -mindepth 1 -type d -exec rm -rf {} +
sha256sum drops.drops.*.rcgu.o | sed "s#  #  cgu4/#"
: drops.rs is also built with the same flags at codegen-units 8, into OUT/cgu8, for 0x4f38ef0
cd "$OUT"; mkdir cgu8; cp "$HERE/drops.rs" cgu8/drops.rs
cd cgu8
rustc +1.95.0 --edition 2021 --crate-type bin --crate-name drops -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=8 -Csave-temps -Clinker=/bin/true -Awarnings --out-dir . drops.rs
find . -maxdepth 1 -type f ! -name "drops.drops.*.rcgu.o" ! -name drops.rs -delete
find . -maxdepth 1 -mindepth 1 -type d -exec rm -rf {} +
sha256sum drops.drops.*.rcgu.o | sed "s#  #  cgu8/#"
: drops_sort48.rs is built with the same flags at codegen-units 16, into OUT/sort48
cd "$OUT"; mkdir sort48; cp "$HERE/drops_sort48.rs" sort48/drops_sort48.rs
cd sort48
rustc +1.95.0 --edition 2021 --crate-type bin --crate-name drops -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 -Csave-temps -Clinker=/bin/true -Awarnings --out-dir . drops_sort48.rs
find . -maxdepth 1 -type f ! -name "drops.drops.*.rcgu.o" ! -name drops_sort48.rs -delete
find . -maxdepth 1 -mindepth 1 -type d -exec rm -rf {} +
sha256sum drops.drops.*.rcgu.o | sed "s#  #  sort48/#"
: ws304 is a cargo workspace, library crate l linked into binary b, ThinLTO and codegen-units 16 from its Cargo.toml.
: It is built into OUT/ws304t, and the post-ThinLTO objects of crate l are kept as OUT/ws304/l-cgu.NN.o
mkdir -p "$OUT/ws304"
CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --quiet --manifest-path "$HERE/ws304/Cargo.toml" --target-dir "$OUT/ws304t"
for f in "$OUT"/ws304t/release/deps/b-*.l-*.rcgu.o.rcgu.o; do n=$(basename "$f" | grep -o "cgu\.[0-9][0-9]*" | head -1); cp "$f" "$OUT/ws304/l-$n.o"; done
rm -rf "$OUT/ws304t"
cd "$OUT"; sha256sum ws304/l-cgu.*.o
: l4 is a cargo package that uses log4rs 1.3.0, calling PatternEncoder::new, ThinLTO and overflow checks from its Cargo.toml.
: It is built into OUT/l4t, and the objects of crate l4 are kept as OUT/l4/l4-cgu.N.o
mkdir -p "$OUT/l4"
CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --quiet --manifest-path "$HERE/l4/Cargo.toml" --target-dir "$OUT/l4t"
for f in "$OUT"/l4t/release/deps/l4-*.l4.*-cgu.*.rcgu.o; do n=$(basename "$f" | grep -o "cgu\.[0-9][0-9]*" | head -1); cp "$f" "$OUT/l4/l4-$n.o"; done
rm -rf "$OUT/l4t"
cd "$OUT"; sha256sum l4/l4-cgu.*.o
: collect324.rs is built with the same flags at codegen-units 16, into OUT/collect. The remap gives std panic
: locations the /rustc/59807616e1fa path of node 115 when the rust-src component is installed, and without rust-src it changes nothing.
cd "$OUT"; mkdir collect; cp "$HERE/collect324.rs" collect/collect324.rs
cd collect
rustc +1.95.0 --edition 2021 --crate-type bin --crate-name drops -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 -Csave-temps -Clinker=/bin/true -Awarnings --remap-path-prefix "$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860" --out-dir . collect324.rs
find . -maxdepth 1 -type f ! -name "drops.drops.*.rcgu.o" ! -name collect324.rs -delete
find . -maxdepth 1 -mindepth 1 -type d -exec rm -rf {} +
sha256sum drops.drops.*.rcgu.o | sed "s#  #  collect/#"
