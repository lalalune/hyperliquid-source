#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "$PWD/work/timeout-producer.XXXXXXXX")
manifest=src/node115-risk-spot-keyed-refresh/Cargo.toml
for pass in first second; do
    root=$tmp/$pass
    cargo +1.95.0 build --offline --locked --release --manifest-path "$manifest" \
        -p rayon -j3 --target-dir "$root"
    deps=$root/release/deps
    libs=("$deps"/librayon-*.rlib)
    test "${#libs[@]}" = 1
    for mode in normal narrow low high; do
        threshold=55
        flags=()
        case "$mode" in
            narrow) flags+=(--cfg no_round) ;;
            low) threshold=35 ;;
            high) threshold=85 ;;
        esac
        mkdir "$root/$mode"
        rustc +1.95.0 --edition=2021 --crate-type=cdylib --crate-name=producer --emit=obj \
            -L dependency="$deps" --extern rayon="${libs[0]}" -Copt-level=2 -Ccodegen-units=4 \
            -Cllvm-args=-threads=3 -Cllvm-args=-inline-threshold="$threshold" -Clto=thin \
            -Coverflow-checks=yes -Crelocation-model=pie "${flags[@]}" --out-dir="$root/$mode" "$here/producer.rs"
    done
done
python3 -B "$here/census.py" "$tmp" "$@"
