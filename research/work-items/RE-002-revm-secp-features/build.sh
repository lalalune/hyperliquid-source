#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
base=research/work-items/RE-002-revm-joint-config
d=work/i23sec
mkdir -p "$d/src"
cp work/i22joint/abase/Cargo.toml "$d/"
cp "$base/positive.lock" "$d/Cargo.lock"
cp research/work-items/RE-002-revm-output-slots/probe.rs "$d/src/main.rs"
sed -i 's/revm_init_abase/revm_sec_compare/g' "$d"/Cargo.{toml,lock}
sed -i 's/"portable"/"portable", "asm-keccak"/' "$d/Cargo.toml"
for v in 9 6; do
    cargo +1.95.0 update --offline --manifest-path "$d/Cargo.toml" -p keccak-asm --precise "0.1.$v"
    cp "$d/Cargo.lock" "$d/asm$v.lock"
    for n in 15 17 16; do
        for pass in a b; do
            out=$d/$v-$n$pass
            mkdir "$out"
            touch "$d/src/main.rs"
            cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --target-dir work/i16b \
                --release --offline --locked --config "profile.release.package.revm-precompile.codegen-units=$n" \
                --message-format=json >"$out/build.json"
            bin=$(python3 -c 'import json,sys
r, = [r for r in map(json.loads, sys.stdin) if r.get("executable") and r["target"]["name"] == "revm_sec_compare"]
assert not r["fresh"]
print(r["executable"])' <"$out/build.json")
            exe=$(find work/i16b/release/deps -samefile "$bin" -name "revm_sec_compare-*" -print)
            test -f "$exe"
            cp "$exe".revm_precompile-*.o "$out/"
        done
    done
done
