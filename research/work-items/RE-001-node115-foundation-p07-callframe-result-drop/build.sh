set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1; rm -rf "$OUT"; mkdir -p "$OUT"; cp "$HERE/drops.rs" "$OUT/drops.rs"
cd "$OUT"
rustc +1.95.0 --edition 2021 --crate-type bin --crate-name drops -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 -Csave-temps -Clinker=/bin/true -Awarnings --out-dir . drops.rs
find . -maxdepth 1 -type f ! -name "drops.drops.*.rcgu.o" ! -name drops.rs -delete
find . -maxdepth 1 -mindepth 1 -type d -exec rm -rf {} +
sha256sum drops.drops.*.rcgu.o
