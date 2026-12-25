#!/usr/bin/env bash
set -euo pipefail
out=$1
p=$(cd "$(dirname "$0")" && pwd)
j=$out/target/release/deps
d=$out/base/release/deps
cache=${CARGO_HOME:-$HOME/.cargo}/registry
index=index.crates.io-1949cf8c6b5b557f
for name in frame code control; do
    unit=$name
    if [[ $name == control ]]; then unit=code; fi
    folder=$out/$name
    mkdir "$folder"
    cp "$p/$unit.rs" "$p/allocator.rs" "$folder/"
    args=(+1.95.0 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -L dependency="$j"
          --remap-path-prefix="$cache/src/$index=/source/vendor" --extern serde="$(cat "$out/serde")"
          --extern alloy_primitives="$(echo "$j"/liballoy_primitives-*.rlib)"
          --extern revm_bytecode="$(echo "$j"/librevm_bytecode-*.rlib)")
    case $name in
        frame)
            cp src/node115-base/src/{liner,record_writer}.rs "$folder/"
            sed -i '/^    pub fn writer(/i\    #[inline(never)]' "$folder/liner.rs"
            sed -i -E 's/^    (stream: Liner|gate: FlushGate),$/    pub(crate) \1,/' "$folder/record_writer.rs"
            args+=(--edition=2024 -Cllvm-args=-inline-threshold=250 -L dependency="$d"
                   --extern lf="$out/liblf.rlib" --extern chrono="$(echo "$d"/libchrono-*.rlib)"
                   --extern anyhow="$(echo "$d"/libanyhow-*.rlib)"
                   --extern node115_base="$(echo "$d"/libnode115_base-*.rlib)"
                   --extern serde_json="$(echo "$j"/libserde_json-*.rlib)")
            ;;
        code)
            args+=(--edition=2021 -L dependency="$out/mp" --extern rmp_serde="$out/mp/librmp_serde.rlib")
            ;;
        control)
            args+=(--edition=2021 --extern rmp_serde="$(echo "$j"/librmp_serde-*.rlib)")
            ;;
    esac
    echo "Build $name"
    rustc "${args[@]}" --crate-type staticlib "$folder/$unit.rs" -o "$folder/lib$unit.a"
    (
        cd "$folder"
        mapfile -t members < <(ar t "lib$unit.a" | grep -E "^lib${unit}[.].*rcgu[.]o$")
        test "${#members[@]}" -gt 0
        ar x "lib$unit.a" "${members[@]}"
    )
    if [[ $name != control ]]; then
        rustc "${args[@]}" --test "$folder/$unit.rs" -o "$folder/tests"
        (cd "$folder" && ./tests --test-threads=1)
    fi
done
