#!/usr/bin/env bash
set -eu
packet=$(cd "$(dirname "$0")" && pwd)
d=$1/target/release/deps
args=()
for name in serde serde_json prims hlevm rethp; do
    lib=("$d"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    args+=(--extern "$name=${lib[0]}")
done
cat "$1/src/src/main.rs" "$packet/checks.rs" > "$1/check.rs"
rustc +1.95.0 --edition=2021 --test -Copt-level=3 -Coverflow-checks=y -Ccodegen-units=2 \
    -Ldependency="$d" "${args[@]}" "$1/check.rs" -o "$1/check"
"$1/check" --test-threads=1
