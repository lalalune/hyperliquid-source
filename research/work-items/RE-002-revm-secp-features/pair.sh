#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
d=work/i23pair
mkdir -p "$d/src"
cp work/i23sec/src/main.rs "$d/src/"
cp -R ~/.cargo/registry/src/*/revm-precompile-36.0.1 "$d/precompile"
cp "$d/precompile/Cargo.toml" "$d/stock.toml"
for m in stock delta; do
    cp work/i23sec/asm6.lock "$d/Cargo.lock"
    cp work/i23sec/Cargo.toml "$d/"
    sed -i 's/revm_sec_compare/revm_sec_pair/g' "$d"/Cargo.{toml,lock}
    sed -i 's/revm-precompile = { version/revm-precompile = { path = "precompile", version/' "$d/Cargo.toml"
    if [ "$m" = delta ]; then
        sed -i '/^\[dependencies.secp256k1\]/,/^\[dependencies.sha2\]/{/^    "rand",$/d;}' "$d/precompile/Cargo.toml"
        diff -u "$d/stock.toml" "$d/precompile/Cargo.toml" || test "$?" = 1
    fi
    cargo +1.95.0 metadata --offline --manifest-path "$d/Cargo.toml" --format-version 1 --filter-platform x86_64-unknown-linux-gnu >/dev/null
    cp "$d/Cargo.lock" "$d/$m.lock"
    for n in 17 15 16; do
        for pass in a b; do
            out=$d/$m-$n$pass
            mkdir "$out"
            touch "$d/src/main.rs"
            cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --target-dir work/i16b \
                --release --offline --locked --config "profile.release.package.revm-precompile.codegen-units=$n" \
                --message-format=json >"$out/build.json"
            bin=$(python3 -c 'import json,sys
r, = [r for r in map(json.loads, sys.stdin) if r.get("executable") and r["target"]["name"] == "revm_sec_pair"]
assert not r["fresh"]
print(r["executable"])' <"$out/build.json")
            exe=$(find work/i16b/release/deps -samefile "$bin" -name "revm_sec_pair-*" -print)
            test -f "$exe"
            cp "$exe".revm_precompile-*.o "$out/"
            if [ "$m" = delta ]; then cp "$exe" "$out/linked"; fi
        done
    done
done
