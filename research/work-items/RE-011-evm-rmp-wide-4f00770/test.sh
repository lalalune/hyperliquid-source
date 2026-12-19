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
out=$(mktemp -d "$1/test.XXXXXX")
cp -R "$1/obj/src" "$out/src"
cat "$here/checks.rs" >> "$out/src/evm_ser_wire.rs"
rustc +1.95.0 --edition=2021 --test -Copt-level=3 -Coverflow-checks=y -Clto=thin \
    -Ldependency="$deps" "${args[@]}" "$out/src/lib.rs" -o "$out/test"
"$out/test" --test-threads=1
