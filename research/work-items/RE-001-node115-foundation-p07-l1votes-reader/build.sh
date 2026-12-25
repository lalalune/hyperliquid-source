set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1; rm -rf "$OUT"; mkdir -p "$OUT/objs"
: harness is a cargo workspace, binary vr_probe, ThinLTO and codegen-units 7 from its Cargo.toml.
: The post-ThinLTO objects of crate vr_probe are kept as OUT/objs/vr_probe-cgu.NN.o
RUSTC_BOOTSTRAP=1 RUSTC_WRAPPER=$HERE/share-generics.sh CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --quiet --manifest-path "$HERE/harness/Cargo.toml" --target-dir "$OUT/t"
for f in "$OUT"/t/release/deps/vr_probe-*.vr_probe.*-cgu.*.rcgu.o; do n=$(basename "$f" | grep -o "cgu\.[0-9][0-9]*" | head -1); cp "$f" "$OUT/objs/vr_probe-$n.o"; done
rm -rf "$OUT/t"
cd "$OUT"; sha256sum objs/*.o
