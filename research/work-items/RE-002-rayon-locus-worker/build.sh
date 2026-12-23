#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
q=research/work-items/RE-002-rayon-list-complete/probe
for d in "$@"; do
    mkdir "$d"
    cp -R "$q" "$d/probe"
    cp research/work-items/RE-002-rayon-root-joins/main.rs "$d/probe/bin_tr2/src/"
    cp src/node115-db/src/{root_dispatch,snapshot_root}.rs "$d/probe/bin_tr2/src/"
    for version in plain retained layout; do
        if test "$version" = retained; then cp "$p/main.rs" "$d/probe/bin_tr2/src/"; fi
        if test "$version" = layout; then
            src="$d/probe/bin_tr2/src"
            sed -n '/^use std::io::{BufWriter, Write};/,/^const _: () = assert!/p' \
                research/work-items/RE-009-node115-abci-root-node-drop/probe.rs >"$src/layout.rs"
            sed 's/use std::io::Sink;/mod layout; use layout::Sink;/' "$p/main.rs" >"$src/main.rs"
        fi
        RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j5 --manifest-path "$d/probe/Cargo.toml" --target-dir "$d/target" --release --locked --offline
        key=$(find "$d/target/release/deps" -name 'hl_i3929_tr2_bin-*' -samefile "$d/target/release/hl_i3929_tr2_bin")
        test -n "$key"
        mkdir "$d/$version"
        cp "$key".hl_i3929_tr2_bin*.rcgu.o "$d/$version/"
        cp "$key" "$d/$version/bin"
    done
done
set -eu
for root in "$@"; do
 dep="$root/target/release/deps"
 flags=()
 for name in rayon tikv_jemallocator; do
    libs=("$dep"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    flags+=(--extern "$name=${libs[0]}")
 done
 for n in 14 13; do
    d=$root/cgu$n
    mkdir "$d"
    rustc +1.95.0 --edition=2021 -L "dependency=$dep" -Copt-level=3 -Coverflow-checks=yes "${flags[@]}" --crate-name probe -Ccodegen-units=$n -Csave-temps -Clto=thin --out-dir "$d" "$root/probe/bin_tr2/src/main.rs"
 done
done
