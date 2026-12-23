set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1; rm -rf "$OUT"; mkdir -p "$OUT/objs"
: harness is a cargo workspace, binary fd_probe plus the Error-model crate errm, ThinLTO and codegen-units 16 from its Cargo.toml.
: The post-ThinLTO objects of crate fd_probe are kept as OUT/objs/fd_probe-cgu.NN.o
CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --quiet --manifest-path "$HERE/harness/Cargo.toml" --target-dir "$OUT/t"
for f in "$OUT"/t/release/deps/fd_probe-*.fd_probe.*-cgu.*.rcgu.o; do n=$(basename "$f" | grep -o "cgu\.[0-9][0-9]*" | head -1); cp "$f" "$OUT/objs/fd_probe-$n.o"; done
rm -rf "$OUT/t"
cd "$OUT"; sha256sum objs/*.o
