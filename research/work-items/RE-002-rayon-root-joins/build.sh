#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
q=research/work-items/RE-002-rayon-list-complete/probe
for d in "$@"; do
    mkdir "$d"
    cp -R "$q" "$d/probe"
    cp "$p/main.rs" "$d/probe/bin_tr2/src/"
    cp src/node115-db/src/{root_dispatch,snapshot_root}.rs "$d/probe/bin_tr2/src/"
    for version in 1.12.1 1.13.0; do
        if test "$version" = 1.13.0; then
            sed -i 's/=1.12.1/=1.13.0/' "$d/probe/lib_tr2/Cargo.toml"
            cp research/work-items/RE-002-rayon-stack-strides/control.lock "$d/probe/Cargo.lock"
        fi
        RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j5 --manifest-path "$d/probe/Cargo.toml" --target-dir "$d/target" --release --locked --offline
        key=$(find "$d/target/release/deps" -name 'hl_i3929_tr2_bin-*' -samefile "$d/target/release/hl_i3929_tr2_bin")
        test -n "$key"
        mkdir "$d/$version"
        cp "$key".hl_i3929_tr2_bin*.rcgu.o "$d/$version/"
        cp "$key" "$d/$version/bin"
    done
done
