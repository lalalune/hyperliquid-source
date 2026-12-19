#!/bin/bash
set -eu
p=$(dirname "$0")
d=work/access-115/${1:?fresh run name}
test ! -e "$d"
mkdir -p "$d/src"
cp "$p"/Cargo.{toml,lock} "$d"
writer=research/work-items/RE-002-i3929-json-bounded-seq-p10/harness/src/main.rs
{
    head -5 "$p/main.rs"
    sed -n '/^\/\/\/ Copy/,/^\/\/\/ Out-of-line/{ /^\/\/\/ Out-of-line/!p; }' "$writer"
    tail -n +6 "$p/main.rs"
} >"$d/src/main.rs"
export RUSTFLAGS="-Csave-temps --remap-path-prefix=$PWD=/src"
for mode in retained default newer; do
    args=(-Cllvm-args=-inline-threshold=100)
    if [[ $mode == default ]]; then args=(); fi
    if [[ $mode == newer ]]; then
        sed -i 's@global-constants/vendor/serde_json-1.0.152@node-runtime/vendor/serde_json-1.0.154@' "$d/Cargo.toml"
        cp "$p/newer.lock" "$d/Cargo.lock"
    fi
    cargo +1.95.0 rustc --release --offline --locked -j5 --manifest-path "$d/Cargo.toml" -- "${args[@]}"
    mkdir "$d/$mode"
    mv "$d"/target/release/deps/access_json-*.access_json.*.rcgu.o "$d/$mode/"
done
sed -i 's/"raw_value", //' "$d/Cargo.toml"
cargo +1.95.0 rustc --release --offline --locked -j5 --manifest-path "$d/Cargo.toml" -- -Cllvm-args=-inline-threshold=100
mkdir "$d/plain"
mv "$d"/target/release/deps/access_json-*.access_json.*.rcgu.o "$d/plain/"
