#!/usr/bin/env bash
# Run from the repository root with a fresh work/ directory.
set -eu
out="$PWD/$1"
src=research/work-items/RE-010-i3924-action-dispatch-perp-dex-limits-wave3
packet=$(dirname "$0")
test ! -e "$out"
mkdir -p "$out"
cp -r "$src"/{Cargo.toml,Cargo.lock,app,ext} "$out/"
sed -i '/^fn main() {/a\    black_box(apply_pair::<()> as fn(_,\&mut _,_)->_);\n    black_box(apply_pair::<LiveAux> as fn(_,\&mut _,_)->_);' "$out/app/src/main.rs"
cat "$packet/pair.rs" >> "$out/app/src/main.rs"
cd "$out"
export CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$out/target"
for setting in default 16 24; do
    flags=()
    if [ "$setting" != default ]; then
        flags+=("-Cllvm-args=-unroll-partial-threshold=$setting")
    fi
    cargo +1.95.0 rustc -p app --release --offline --locked -- -Csave-temps "${flags[@]}"
    rel=target/release
    tag=$(find "$rel/deps" -samefile "$rel/app" -printf '%f')
    mkdir "$setting"
    cp "$rel/deps/$tag".app.*.rcgu.o "$setting/"
done
