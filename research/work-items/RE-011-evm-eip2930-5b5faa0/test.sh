#!/usr/bin/env bash
set -eu
here=$(cd "$(dirname "$0")" && pwd)
deps=$1/target/release/deps
args=()
for name in serde rmp rmp_serde serde_json alloy_primitives tikv_jemallocator; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
cat "$2/src/lib.rs" "$here/checks.rs" > "$2/src/test.rs"
rustc +1.95.0 --edition=2021 --test -Copt-level=3 -Coverflow-checks=y -Clto=thin \
    -Ldependency="$deps" "${args[@]}" "$2/src/test.rs" -o "$2/test"
"$2/test" --test-threads=1
