#!/bin/bash
set -eu
p=$(dirname "$0")
d=$(mktemp -d work/p02obj.XXXXXXXX)
echo "$d" >work/p02-last-build
mkdir -p "$d"
CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build -j2 --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir work/p02deps --release -p chrono
deps=work/p02deps/release/deps
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-type=cdylib -Clto=thin -Ccodegen-units=16 -Csave-temps -Ldependency="$deps" --extern chrono="$(echo $deps/libchrono-*.rlib)" --out-dir "$d" "$p/numeric.rs"
nm -A -S "$d"/numeric*.rcgu.o |grep 'L1Map.*5entry'|cut -c1-180
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node-runtime/Cargo.toml --target-dir work/p02build --test step_samplers
deps=work/p02build/debug/deps
args=()
for lib in chrono global_constants node_runtime node115_base; do
    files=("$deps"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 --edition=2024 --test -Ldependency="$deps" "${args[@]}" -o "$d/tests" "$p/numeric.rs"
"$d/tests" --test-threads=1
