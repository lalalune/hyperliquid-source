#!/usr/bin/env bash
# Run from the repository root. Only the independently compiled Rust harness is linked.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cd "$root"
mkdir "${1:?new scratch directory under work/}"
out=$(cd "$1" && pwd)
[[ "$out" == "$root"/work/* ]]
p=research/work-items/RE-005-node115-vote-msgpack-serializers
base=4ee5fb0e460f1b49ddf71de817192f49a1ba31c0
mkdir -p "$out/input/research/work-items"
if [ -d "$p" ]; then
    cp -R "$p" "$out/input/$p"
else
    git archive "$base" "$p" | tar -x -C "$out/input"
fi
ln -s "$root/src" "$out/input/src"
lib=research/work-items/RE-012-node115-tuple-line-writers
ln -s "$root/$lib" "$out/input/$lib"
(
    cd "$out/input/$p"
    echo "2837df87cb26a2f48a55300c9070e27e8baf2a46b58ca9349eadd5764a1a27aa  MANIFEST.sha256" | sha256sum -c -
    sha256sum -c MANIFEST.sha256
)
export CARGO_INCREMENTAL=0 RUSTFLAGS="-Csymbol-mangling-version=v0"
rustc +1.95.0 -Vv
cargo +1.95.0 rustc --manifest-path "$out/input/$p/third/Cargo.toml" --locked --offline \
    --release -j1 --quiet --target-dir "$out/third" -- -Csave-temps
python3 -B "$here/validator.py" --build "$out" "${@:2}"
