#!/usr/bin/env bash
# Run from the repository root. The captured ELF and linked fixtures are never executed.
set -euo pipefail
test "$#" -eq 1
out=$(realpath -m "$1")
test ! -e "$out"
mkdir -p "$out"
p=$(cd "$(dirname "$0")" && pwd)
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$out/deps" RUSTFLAGS=-Csave-temps PYTHONDONTWRITEBYTECODE=1
unset RUSTC_BOOTSTRAP CARGO_ENCODED_RUSTFLAGS
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
sha256sum -c "$p/inputs.sha256"
python3 -B research/work-items/RE-009-i3910-shard-placement/route.py "$out/layout"
h=$out/layout/research/work-items/RE-009-node115-storage-shard-router-byte-matches
# The node115-db manifest now depends on vendored shlex 1.3.0. Resolve the
# copied manifest offline, then require the exact scratch lock digest.
cargo +1.95.0 metadata --offline --manifest-path "$h/Cargo.toml" --format-version=1 >"$out/metadata.json"
echo "01031438a47de5c7eaab6678592e415df14d28dd42dba9a28cebb7dcd3863c3d  $h/Cargo.lock" | sha256sum -c -
cargo +1.95.0 build -j1 --release --locked --offline --manifest-path "$h/Cargo.toml"
for c in $(python3 -B "$p/variants.py"); do
    dir="$out/$c"
    mkdir "$dir"
    python3 -B "$p/variants.py" "$c" "$dir/typed.rs"
    echo "compile $c"
    bash "$p/compile.sh" "$out/deps" "$dir" "$c"
done
python3 -B "$p/capture.py" "$out"
python3 -B "$p/model.py" "$out/builds.json"
