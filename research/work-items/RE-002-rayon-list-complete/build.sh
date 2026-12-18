#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
p=research/work-items/RE-002-rayon-list-complete
for pass in a b; do
    d=work/i28folder-$pass
    mkdir "$d"
    cp -R "$p/probe" "$d/"
    for variant in 16 4 required; do
        n=$variant
        if test "$variant" = required; then
            n=16
            sed -i 's/Option<Vec<\[u64; 2\]>>/Vec<[u64; 2]>/g' "$d/probe/bin_tr2/src/main.rs"
        fi
        cargo +1.95.0 build --manifest-path "$d/probe/Cargo.toml" --target-dir "$d/target" \
            --release --locked --offline --config "profile.release.codegen-units=$n"
        key=$(find "$d/target/release/deps" -name 'hl_i3929_tr2_bin-*' -samefile "$d/target/release/hl_i3929_tr2_bin")
        test -n "$key"
        mkdir "$d/$variant"
        cp "$key".hl_i3929_tr2_*.rcgu.o "$d/$variant/"
        cp "$key" "$d/$variant/bin"
    done
done
