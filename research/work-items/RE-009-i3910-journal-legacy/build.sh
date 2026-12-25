#!/usr/bin/env bash
# Run from the repository root, using a new output directory on Linux x86-64.
set -euo pipefail
here=$(dirname "$0")
out=$1
[[ "$out" =~ ^work/[a-z0-9-]+$ ]]
test ! -e "$out"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUSTUP_TOOLCHAIN=1.95.0
mkdir -p "$out"
uname -sm
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cc --version | head -1
python3 -V
deps=$out-decoder
if [[ $# == 2 ]]; then
    deps=$2
else
    # Use the existing pinned graph only to build prerequisite libraries.
    decoder=research/work-items/RE-009-i3910-contract-decoder
    bash -c "$(sed -E 's/-j4/-j1/g' "$decoder/build.sh")" \
        "$decoder/build.sh" "$deps" >"$out/decoder.log" 2>&1 ||
        { tail -30 "$out/decoder.log"; exit 1; }
fi
echo "9f8c7118d58cf21f1f81acafa6e44affa97c7717786addbed5e0eab4b6240057  $deps/probe/Cargo.lock" | sha256sum -c -
python3 -B "$here/build.py" "$out" "$deps/target/release/deps"
python3 -B "$here/compiler.py" "$out"
for f in compiler.json unlinked.bin; do
    sha256sum "$out/$f"
    cmp "$out/$f" "$here/$f"
done
