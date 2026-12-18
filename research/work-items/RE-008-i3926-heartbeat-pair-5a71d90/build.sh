#!/bin/bash
set -eu
dir=$1
test ! -e "$dir"
mkdir -p "$dir"/{home,primary,control}
src=research/work-items/RE-001-node115-foundation-latency-status
old=research/work-items/RE-008-i3926-heartbeat-collect-5b72830
cp "$(dirname "$0")/project.rs" "$dir/"
sha256sum "$src/Cargo.lock" "$src/src/main.rs" "$old/query9.rs" "$dir/project.rs"
CARGO_HOME="$dir/home" RUSTFLAGS=-Csymbol-mangling-version=v0 cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$src/Cargo.toml" --target-dir "$dir/out"
dep="$dir/out/release/deps"
sed 's/^    tracker:/    pub tracker:/' research/work-items/RE-001-node115-foundation-latency-status/src/main.rs >"$dir/status.rs"
sed -e '/black_box(status::contains/c\    std::hint::black_box(project::producer as *const ());' -e '/^mod status;/a mod project;' research/work-items/RE-008-i3926-heartbeat-collect-5b72830/query9.rs >"$dir/query9.rs"
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -L dependency="$dep")
for name in base chrono tikv_jemallocator;do
 lib=("$dep"/lib"$name"-*.rlib)
 flags+=(--extern "$name=${lib[0]}")
done
for run in primary control; do
    units=5
    if test "$run" = control; then units=16; fi
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units="$units" -Clto=thin -Csave-temps \
        -Cllvm-args=-inline-threshold=100 -Cllvm-args=-import-instr-limit=60 \
        --out-dir "$dir/$run" "$dir/query9.rs"
done
