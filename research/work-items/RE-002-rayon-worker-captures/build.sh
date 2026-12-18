#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
p=research/work-items/RE-002-rayon-worker-captures
q=research/work-items/RE-002-rayon-list-complete/probe
for pass in a b; do
    d=work/i28worker-$pass
    mkdir "$d"
    cp -R "$q" "$d/probe"
    cp "$p/lib.rs" "$d/probe/lib_tr2/src/"
    for variant in main words; do
        cp "$p/$variant.rs" "$d/probe/bin_tr2/src/main.rs"
        cargo +1.95.0 build --manifest-path "$d/probe/Cargo.toml" --target-dir "$d/target" --release --locked --offline
        key=$(find "$d/target/release/deps" -name 'hl_i3929_tr2_bin-*' -samefile "$d/target/release/hl_i3929_tr2_bin")
        test -n "$key"
        mkdir "$d/$variant"
        cp "$key".{hl_i3929_tr2_*,rayon_core*}.rcgu.o "$d/$variant/"
        cp "$key" "$d/$variant/bin"
    done
done
