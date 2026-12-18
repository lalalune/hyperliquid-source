#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
base=work/i17defaultv1
probe=research/work-items/RE-002-revm-output-slots/probe.rs
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for mode in abase aold akzg alate ahash; do
    d=work/i22joint/$mode
    mkdir -p "$d/src"
    cp "$base"/Cargo.{toml,lock} "$d/"
    cp "$probe" "$d/src/main.rs"
    sed -i "s/revm_output_probe/revm_init_$mode/g" "$d"/Cargo.{toml,lock}
    v=1.6.1
    case $mode in
        aold) v=1.5.2 ;;
        alate) v=1.8.1 ;;
        akzg) sed -i 's/"portable"/"portable", "c-kzg"/' "$d/Cargo.toml" ;;
        ahash) sed -i 's/"portable"/"portable", "hashbrown"/' "$d/Cargo.toml" ;;
    esac
    sed -i "/^\[profile.release\]/i alloy-primitives = \"=$v\"" "$d/Cargo.toml"
    if [ "$mode" = abase ]; then
        cp "$p/positive.lock" "$d/Cargo.lock"
    else
        cargo +1.95.0 metadata --offline --manifest-path "$d/Cargo.toml" --format-version 1 \
            --filter-platform x86_64-unknown-linux-gnu >/dev/null
    fi
    grep " $d/Cargo.lock$" "$p/locks.sha256" | sha256sum -c -
    units=(15)
    if [ "$mode" = abase ]; then units+=(16); fi
    for n in "${units[@]}"; do
        args=()
        if [ "$n" = 15 ]; then
            args=(--config 'profile.release.package.revm-precompile.codegen-units=15')
        fi
        for pass in a b; do
            out=$d/$n$pass
            mkdir "$out"
            touch "$d/src/main.rs"
            cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --target-dir work/i16b \
                --release --offline --locked "${args[@]}" --message-format=json >"$out/build.json"
            bin=$(python3 -c 'import json,sys
r, = [r for r in map(json.loads, sys.stdin) if r.get("executable") and r["target"]["name"] == sys.argv[1]]
assert not r["fresh"]
print(r["executable"])' "revm_init_$mode" <"$out/build.json")
            exe=$(find work/i16b/release/deps -samefile "$bin" -name "revm_init_$mode-*" -print)
            test -f "$exe"
            cp "$exe".revm_precompile-*.o "$out/"
        done
    done
done
