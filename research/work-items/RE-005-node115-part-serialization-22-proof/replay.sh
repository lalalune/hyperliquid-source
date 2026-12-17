#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
src=src/node115-signed-scalar
out=work/s22build
mkdir -p "$out"
rustc +1.95.0 -V
cargo +1.95.0 -V
python3 -c 'import elftools; print("pyelftools", elftools.__version__)'
sha256sum "$src"/{lib.rs,claimed.rs,tests/claimed.rs,compare.rs,Cargo.lock} src/bincode-fork/{Cargo.lock,src/de.rs}
for mode in debug release; do
    flags=()
    if [[ $mode == release ]]; then flags+=(--release); fi
    echo "$mode"
    cargo +1.95.0 test --quiet --offline --locked -j2 --manifest-path "$src/Cargo.toml" --target-dir "$out" "${flags[@]}"
done
cargo +1.95.0 build --quiet --offline --locked -j2 --manifest-path src/bincode-fork/Cargo.toml --target-dir "$out"
cargo +1.95.0 build --quiet --offline --locked -j2 --manifest-path "$src/Cargo.toml" --target-dir "$out"
rustc +1.95.0 --edition=2021 "$src/compare.rs" --extern node115_signed_scalar="$out/debug/libnode115_signed_scalar.rlib" --extern bincode_fork="$out/debug/libbincode_fork.rlib" -L dependency="$out/debug/deps" -o "$out/compare"
python3 "$packet/verify.py" "$out/compare"
